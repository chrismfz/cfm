#!/usr/bin/env bash
#
# install-edge.sh — prepare cfm-edge (chrismfz/cfm-edge) as this node's edge
#
# cfm-edge is CFM's own edge package: nginx.org nginx + the OpenResty Lua set,
# laid out like a distro package. This script installs it (the rpm on EL, the
# .deb on Debian / Ubuntu, from the same repo as cfm), ADOPTS it (CFM's edge config and sidecars in /etc/cfm-edge,
# tested together from a staging dir with `cfm-edge -t` before any of them
# goes in place) and makes the node ready to switch.
#
# It NEVER touches the live edge or the DNAT: no systemctl start / stop /
# restart / enable / disable, no `cfm dnat` / `cfm edge` switch, and the IPv6 listen script only
# as a cfm-edge-scoped `prepare`, which never reloads
# (scripts/tests/check_install_edge.sh pins it). The switch and the way back are printed at the end, for the engine
# that runs now: `cfm edge off` first (the origin serves directly; `cfm dnat
# off` on an older cfm), then the
# systemctl swap at leisure (both edges bind :9080 / :9043 and the panel
# listener ports, so only one runs at a time), then `cfm edge on`.
#
# Adoption is what makes every later CFM upgrade keep cfm-edge's config and
# sidecars current (package-proxy-config-deploy.sh deploys only to an adopted
# cfm-edge: its live nginx.conf carries the line `# cfm-edge-adopted-by: cfm`).
#
# Layout:
#   Binary:        /usr/sbin/cfm-edge             (cfm-edge package)
#   Config:        /etc/cfm-edge/nginx.conf       (= /usr/share/cfm/configs/cfm-edge.conf)
#   Sidecars:      /etc/cfm-edge/{trusted_proxies,challenge_waf_bypass,cfm-panel-listeners}.conf
#   CFM Lua:       /var/lib/cfm/lua/              (cfm package)
#   Logs:          /var/log/cfm-edge/             (rotated by the cfm-edge package)
#   Caches:        /var/cache/nginx/              (cfm_static + cfm_micro_<ttl>s)
#   Temp dirs:     /var/lib/cfm/nginx/*           (cfm:cfm)
#   PID:           the package's (its compiled default = its unit's PIDFile;
#                  CFM's config sets none, so cfm-edge can move it)
#
# Usage: bash scripts/install-edge.sh
#   CFM_EDGE_SKIP_INSTALL=1   do not install the package (it must already be there)
#   CFM_SKIP_REALIP=1         skip `cfm realip fix`

# bash only. Run as `sh install-*.sh`, this script would not stop at once: sh
# (dash on Debian; bash 4.4 in POSIX mode on EL8, which refuses `<(...)`)
# defines the functions as it reaches them, so it ran the first steps and
# failed half-way (EL8, 2026-11-20: "syntax error near unexpected token `<'",
# then "command not found"). Re-run under bash before any step; once only.
# The re-run drops POSIXLY_CORRECT / SHELLOPTS (they would put bash back in
# POSIX mode) and marks itself with this script's path, so a second POSIX
# start of the same script errors instead of looping; the mark is cleared
# after, so no child inherits it.
case "${BASH_VERSION:-}:${SHELLOPTS:-}" in
    :* | *posix*)
        # From stdin or sh -c, $0 is the shell itself (sh, /bin/sh, dash),
        # which is a file too: never re-run that.
        case "${0##*/}" in sh | dash | bash | ash | ksh | mksh | zsh | -sh | -dash | -bash) cfm_no_file=1 ;; *) cfm_no_file= ;; esac
        if [ -n "$cfm_no_file" ] || [ ! -f "$0" ]; then
            echo "This script needs bash: run the file with bash (bash scripts/install-*.sh), not from stdin or sh -c" >&2
            exit 1
        fi
        if [ "${CFM_BASH_REEXEC:-}" = "$0" ]; then
            echo "This script needs bash outside POSIX mode: run it as  bash '$0'" >&2
            exit 1
        fi
        CFM_BASH_REEXEC="$0" exec env -u POSIXLY_CORRECT -u SHELLOPTS bash -- "$0" "$@"
        ;;
esac
unset CFM_BASH_REEXEC

set -euo pipefail

readonly CFM_SHARED_LUA_DIR="/var/lib/cfm/lua"
# Every Lua module the package ships to $CFM_SHARED_LUA_DIR. Kept equal to
# configs/lua/*.lua by scripts/tests/check_shared_lua_layout.sh, as in the
# other two installers: a missing module either takes the edge down or
# silently disables an armed security control, so the pre-flight dies on it.
readonly CFM_LUA_MANIFEST=(
    cfm.lua cfm_ask.lua cfm_bridge_cfg.lua cfm_cache.lua cfm_certs.lua cfm_cfg.lua
    cfm_clamav.lua cfm_clearance.lua cfm_decision.lua cfm_edgeban.lua cfm_filecache.lua
    cfm_fppolicy.lua cfm_hostmatch.lua cfm_native.lua
    cfm_panel.lua cfm_panel_hosts.lua cfm_panel_tunnel.lua
    cfm_pcw.lua cfm_post.lua cfm_purge.lua cfm_rules.lua cfm_shdict.lua cfm_stats.lua cfm_tables.lua
    cfm_tlsfp.lua cfm_waf.lua
    cfm_waf_excluded.lua cfm_waf_modes.lua cfm_waf_native_request.lua cfm_waf_util.lua
)

readonly EDGE_BIN="/usr/sbin/cfm-edge"
readonly EDGE_CONF_DIR="/etc/cfm-edge"
# Its log dir (CFM_CFMEDGE_LOG_DIR, which cfm-edge-listen-v6.sh reads too, is
# the test seam of scripts/tests/check_install_edge.sh).
readonly EDGE_LOG_DIR="${CFM_CFMEDGE_LOG_DIR:-/var/log/cfm-edge}"
readonly EDGE_MAIN_CONF="$EDGE_CONF_DIR/nginx.conf"
readonly CFM_CONFIGS="/usr/share/cfm/configs"
readonly EDGE_SRC_CONF="$CFM_CONFIGS/cfm-edge.conf"
# Must stay equal to CFMEDGE_ADOPT_MARKER in package-proxy-config-deploy.sh
# (check_install_edge.sh pins it).
readonly EDGE_ADOPT_MARKER="# cfm-edge-adopted-by: cfm"

log()  { echo "[+] $*"; }
warn() { echo "[!] $*" >&2; }
die()  { echo "[ERROR] $*" >&2; exit 1; }

need_root() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        die "Please run as root"
    fi
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# cfm-edge ships as one rpm for EL 8/9/10 and its .deb (the same files, for
# Debian 12+ / Ubuntu 22.04+), both from the nixpal repo cfm comes from.
PKG_FAMILY=""
require_supported_os() {
    [ -r /etc/os-release ] || die "cannot read /etc/os-release"
    # shellcheck disable=SC1091
    . /etc/os-release
    case " ${ID:-} ${ID_LIKE:-} " in
        *" rhel "*|*" centos "*|*" fedora "*|*" almalinux "*|*" rocky "*|*" cloudlinux "*)
            PKG_FAMILY=rpm
            command_exists rpm || die "rpm not found" ;;
        *" debian "*|*" ubuntu "*)
            PKG_FAMILY=deb
            command_exists dpkg-query || die "dpkg-query not found"
            require_deb_release ;;
        *) die "cfm-edge is packaged for EL (AlmaLinux / Rocky / RHEL / CloudLinux 8, 9, 10) and Debian 12+ / Ubuntu 22.04+; this is ${ID:-unknown}" ;;
    esac
}

# The .deb's floor: Debian 12 / Ubuntu 22.04. Older releases would install it
# (its Depends are met), but their systemd predates the unit's ProtectProc=
# (systemd 247) and runs the edge with that part of the sandbox silently
# ignored. Derivatives (ID_LIKE=debian / ubuntu) are judged by
# the Debian or Ubuntu release they name; an unknown one is refused.
require_deb_release() {
    local base ver major
    case " ${ID:-} " in
        " ubuntu ") base=ubuntu; ver="${VERSION_ID:-}" ;;
        " debian ") base=debian; ver="${VERSION_ID:-}" ;;
        *)
            case " ${ID_LIKE:-} " in
                *" ubuntu "*) base=ubuntu; ver="${UBUNTU_VERSION_ID:-}" ;;
                *) base=debian; ver="$(cut -d. -f1 /etc/debian_version 2>/dev/null || true)" ;;
            esac ;;
    esac
    major="${ver%%.*}"
    case "$major" in ''|*[!0-9]*)
        die "cannot tell which ${base} release this is (${ID:-?} ${VERSION_ID:-?}): the cfm-edge .deb needs Debian 12+ / Ubuntu 22.04+" ;;
    esac
    if [ "$base" = ubuntu ] && [ "$major" -lt 22 ]; then
        die "the cfm-edge .deb needs Ubuntu 22.04+ (its unit's sandbox needs systemd 247+); this is Ubuntu ${ver}"
    fi
    if [ "$base" = debian ] && [ "$major" -lt 12 ]; then
        die "the cfm-edge .deb needs Debian 12+ (its unit's sandbox needs systemd 247+); this is Debian ${ver}"
    fi
}

# The installed cfm-edge (name and version), or nothing when it is not
# installed. Decided by the package manager's own answer, never its text:
# rpm translates "is not installed".
installed_cfm_edge() {
    if [ "$PKG_FAMILY" = deb ]; then
        # dpkg-query exits 1 for a package it does not know: under set -e and
        # pipefail that would end the script, silently, inside $(...).
        dpkg-query -W -f='${Status} ${Version}\n' cfm-edge 2>/dev/null \
            | awk '$1 == "install" && $3 == "installed" { print "cfm-edge " $4 }' || true
    elif rpm -q cfm-edge >/dev/null 2>&1; then
        rpm -q --qf 'cfm-edge %{VERSION}-%{RELEASE}\n' cfm-edge 2>/dev/null || true
    fi
}

# CFM must be installed and new enough to ship the cfm-edge config.
require_cfm() {
    [ -f "$EDGE_SRC_CONF" ] || die "$EDGE_SRC_CONF missing: install or upgrade the cfm package first (cfm-edge support arrived with configs/cfm-edge.conf)"
    grep -qxF "$EDGE_ADOPT_MARKER" "$EDGE_SRC_CONF" \
        || die "$EDGE_SRC_CONF has no adoption line ($EDGE_ADOPT_MARKER): upgrade the cfm package"
}

install_cfm_edge_package() {
    local have
    have="$(installed_cfm_edge)"
    if [ -n "$have" ]; then
        log "cfm-edge already installed: $have"
        return 0
    fi
    if [ "${CFM_EDGE_SKIP_INSTALL:-0}" = "1" ]; then
        die "cfm-edge is not installed and CFM_EDGE_SKIP_INSTALL=1"
    fi
    if [ "$PKG_FAMILY" = deb ]; then
        command_exists apt-get || die "apt-get not found"
        log "Installing cfm-edge (apt, from the repo cfm comes from)"
        # A node that installed cfm long ago may have stale lists without
        # cfm-edge: refresh them once when the first try cannot find it.
        if ! DEBIAN_FRONTEND=noninteractive apt-get -y install cfm-edge; then
            log "Refreshing the apt lists and trying again"
            apt-get update || die "apt-get update failed (its error is above)"
            DEBIAN_FRONTEND=noninteractive apt-get -y install cfm-edge \
                || die "could not install cfm-edge: apt's error is above. Usual causes: the nixpal repo (the one cfm comes from) is not configured, another apt/dpkg run holds the lock (unattended-upgrades), or a dependency cannot be met"
        fi
    else
        local pm
        if command_exists dnf; then pm=dnf; elif command_exists yum; then pm=yum; else die "neither dnf nor yum found"; fi
        log "Installing cfm-edge ($pm, from the repo cfm comes from)"
        "$pm" -y install cfm-edge || die "could not install cfm-edge: $pm's error is above. Usual causes: the nixpal repo (the one cfm comes from) is not configured, or a dependency cannot be met"
    fi
    have="$(installed_cfm_edge)"
    [ -n "$have" ] || die "the install reported success but cfm-edge is not installed"
    log "Installed: $have"
}

# ─────────────────────────────────────────────────────────────────────────────
# CFM pre-flight (cfm-edge.conf uses "user cfm;")
# ─────────────────────────────────────────────────────────────────────────────

ensure_cfm_user_exists() {
    id -u cfm >/dev/null 2>&1 || die "the cfm user does not exist: cfm-edge.conf runs its workers as 'user cfm;' (the cfm package creates it)"
    log "cfm user exists"
}

ensure_cfm_temp_dirs() {
    # cfm-edge.conf sets client_body_temp_path / proxy_temp_path under
    # /var/lib/cfm/nginx, shared with the other engines; workers run as cfm.
    local d
    for d in /var/lib/cfm/nginx/client_body_temp /var/lib/cfm/nginx/proxy_temp; do
        [ -d "$d" ] || { mkdir -p "$d"; log "Created CFM temp dir: $d"; }
        chown -R cfm:cfm "$d"
    done
}

create_default_certs_if_missing() {
    local cert_dir=/var/lib/cfm/certs/selfsigned
    local cert_file="$cert_dir/fullchain.pem" key_file="$cert_dir/privkey.pem"

    if [ -s "$cert_file" ] && [ -s "$key_file" ]; then
        log "Default certs already present: $cert_file and $key_file"
    else
        command_exists openssl || die "openssl not found: needed for the fallback cert ($cert_dir)"
        log "Creating self-signed fallback cert in: $cert_dir"
        mkdir -p "$cert_dir"
        openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
            -keyout "$key_file" -out "$cert_file" \
            -subj "/C=GR/ST=State/L=City/O=CFM/CN=localhost"
    fi
    chown root:cfm "$cert_file" "$key_file"
    chmod 0640 "$cert_file" "$key_file"

    su -s /bin/sh -c "test -r '$cert_file' && test -r '$key_file'" cfm >/dev/null 2>&1 \
        || die "Fallback cert/key are not readable by the cfm group: $cert_dir"
    log "Fallback cert preflight passed"
}

validate_shared_lua_runtime() {
    local missing=() name
    for name in "${CFM_LUA_MANIFEST[@]}"; do
        [ -r "$CFM_SHARED_LUA_DIR/$name" ] || missing+=("$CFM_SHARED_LUA_DIR/$name")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        die "Missing required CFM Lua files in shared runtime: ${missing[*]}"
    fi
    log "CFM Lua runtime complete: $CFM_SHARED_LUA_DIR"
}

ensure_cache_dirs() {
    # Every proxy_cache_path dir must exist before `-t` below. ONE helper,
    # shared with the packages and the other installers.
    local here helper
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    for helper in "$here/cfm-cache-dirs.sh" /usr/share/cfm/scripts/cfm-cache-dirs.sh; do
        [ -f "$helper" ] && break
        helper=""
    done
    [ -n "$helper" ] || die "cfm-cache-dirs.sh not found next to this installer or in /usr/share/cfm/scripts"
    if sh "$helper"; then
        log "Site Cache dirs ready under /var/cache/nginx"
    else
        warn "Site Cache dir provisioning reported a problem (see above)"
    fi
}

check_lua_token_files() {
    # The daemon writes the Lua token files; they stay root:cfm 0640
    # (CLAUDE.md §5). Missing on a node whose daemon never ran: say so.
    local f
    for f in "$CFM_SHARED_LUA_DIR/cfm_token.lua" "$CFM_SHARED_LUA_DIR/cfm_bridge_token.lua"; do
        if [ -f "$f" ]; then
            chown root:cfm "$f"
            chmod 0640 "$f"
            log "Token file ready (root:cfm 0640): $f"
        else
            warn "Token file missing: $f (start the cfm daemon once to generate it)"
        fi
    done
}

# ─────────────────────────────────────────────────────────────────────────────
# Adoption: sidecars and the main config are staged and tested TOGETHER, and
# only a passing set goes into /etc/cfm-edge (as package-proxy-config-deploy.sh
# does). A failed test leaves the live dir exactly as it was.
# ─────────────────────────────────────────────────────────────────────────────

readonly EDGE_SIDECARS=(trusted_proxies.conf challenge_waf_bypass.conf cfm-panel-listeners.conf)
# Same lock as package-proxy-config-deploy.sh: a cfm upgrade running at the
# same time must not interleave its writes to /etc/cfm-edge with ours.
readonly CFM_DEPLOY_LOCK="/run/cfm-proxy-config-deploy.lock"
STAGE=""
LOG_SNAPSHOT=""
LOG_SNAPSHOT_TAKEN=0

cleanup() {
    if [ -n "$STAGE" ] && [ -d "$STAGE" ]; then
        rm -rf -- "$STAGE"
    fi
    # A run interrupted during a config test (a no-op otherwise: each
    # snapshot is used once).
    drop_test_created_logs
    return 0
}
trap cleanup EXIT

render_panel_listener_template() {
    local listener_dest="$1"
    local src="$CFM_CONFIGS/cfm-panel-listeners.conf.in"
    [ -f "$src" ] || die "panel listener template not found: $src"
    sed -e "s|@ENGINE@|cfm-edge|g" -e "s|@LISTENER_DEST@|${listener_dest}|g" "$src"
}

take_deploy_lock() {
    command_exists flock || { warn "flock not found: not serialised with a concurrent cfm package deploy"; return 0; }
    exec 9>>"$CFM_DEPLOY_LOCK" || die "cannot open the deploy lock $CFM_DEPLOY_LOCK"
    flock -w 300 9 || die "a cfm package deploy has held $CFM_DEPLOY_LOCK for 5 minutes; try again when it is done"
}

# Release it as soon as the commit is done: fd 9 is inherited by every child,
# and a daemon a later step starts (`cfm realip fix` may start httpd) would
# hold the lock for good, so every cfm upgrade would skip its edge deploy.
release_deploy_lock() {
    { flock -u 9; exec 9>&-; } 2>/dev/null || true
}

# nginx -t creates every log file it names. On a node whose live edge is not
# cfm-edge yet, fresh empty files in /var/log/cfm-edge would become the
# newest edge logs the daemon's log tools read (internal/edgelog: the newest
# mtime wins). Remember what was there, and remove only the EMPTY regular
# files the tests created, never while cfm-edge may run (cfm_edge_may_run).
# The same rule as cfm-edge-listen-v6.sh's engine_test.
snapshot_edge_logs() {
    # The trailing / makes find list a symlinked log dir's files (without it
    # find lists the symlink alone, and -type f nothing).
    # find failing (the dir missing or unreadable) takes no snapshot, and
    # nothing is dropped afterwards (pipefail carries find's status).
    LOG_SNAPSHOT_TAKEN=0
    LOG_SNAPSHOT="$(find "$EDGE_LOG_DIR/" -maxdepth 1 -type f 2>/dev/null | sort)" && LOG_SNAPSHOT_TAKEN=1
    return 0
}

# cfm_edge_may_run: true unless cfm-edge.service is plainly down and no
# cfm-edge process exists. `is-active --quiet` alone reads a unit that is
# still `activating` (or `reloading`) as down, and a cfm-edge started after
# the snapshot holds its new, still-empty logs open: removing them would
# send its log lines to deleted files.
cfm_edge_may_run() {
    if command_exists systemctl; then
        case "$(systemctl is-active cfm-edge.service 2>/dev/null)" in
            inactive | failed | unknown | "") ;;
            *) return 0 ;;
        esac
    fi
    command_exists pgrep && pgrep -x cfm-edge >/dev/null 2>&1 && return 0
    return 1
}

# A no-op without a snapshot; each snapshot is used once.
drop_test_created_logs() {
    [ "$LOG_SNAPSHOT_TAKEN" -eq 1 ] || return 0
    LOG_SNAPSHOT_TAKEN=0
    cfm_edge_may_run && return 0
    local f
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        grep -qxF -- "$f" <<<"$LOG_SNAPSHOT" && continue
        if [ -f "$f" ] && [ ! -L "$f" ] && [ ! -s "$f" ] && rm -f -- "$f"; then
            log "Removed $f (empty, created by the cfm-edge config test; cfm-edge is not running)"
        fi
    done < <(find "$EDGE_LOG_DIR/" -maxdepth 1 -type f 2>/dev/null)
    return 0
}

# edge_test ARGS: `cfm-edge -t ARGS`, with -e /dev/null where the binary
# offers it (nginx >= 1.19.5; `-h` lists it). A build whose startup error log
# is a file (nginx.org's --error-log-path, /var/log/cfm-edge/error.log) would
# otherwise append the test's [warn] / [emerg] to it, and a file with content
# is never dropped: it would be read as the newest edge error log. The
# messages still reach the operator on stderr. -h is captured first: under
# pipefail an early `grep -q` exit could SIGPIPE the binary and read as "no -e".
edge_test() {
    local help
    help="$("$EDGE_BIN" -h 2>&1 || true)"
    if grep -q '^[[:space:]]*-e filename' <<<"$help"; then
        "$EDGE_BIN" -e /dev/null -t "$@"
    else
        "$EDGE_BIN" -t "$@"
    fi
}

# CFM's config has cfm-edge's own certificate store and no Lua one behind it
# (docs/ssl-collector.md "Phase 4c"): a cfm-edge without own= refuses it. Say
# so before anything is staged. An unreadable binary is unknown: the config
# test decides.
require_own_store() {
    sed 's/#.*//' "$EDGE_SRC_CONF" | grep -E '^[[:space:]]*cfm_certs_shadow[[:space:]].*[[:space:]]own=on' >/dev/null || return 0
    local rc=0
    grep -qaF cfm_certs_own_v1 "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's edge config (no own=, cfm-edge before 2026-12-24): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # and CFM's Lua has no check of the clearance cookie behind cfm-edge's
    rc=0
    grep -qaF cfm_clear_check_v1 "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's Lua (it cannot check the clearance cookie, cfm-edge before 1.31.11-20261227.231205): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # its config, the guard of the challenge's cookies (cfm-edge NATIVE-CLEARANCE.md, C5)
    rc=0
    grep -qaF cfm_clear_guard "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's edge config (no cfm_clear_guard): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # and the throttles' counters (cfm-edge NATIVE-TABLES.md, "The throttles")
    rc=0
    grep -qaF cfm_throttle "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's edge config (no cfm_throttle): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # and the line of each request, which the daemon lives on (cfm-edge NATIVE-LOG.md)
    rc=0
    grep -qaF "a line of each request to" "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's edge config (no cfm_log): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # and what the edge does now (cfm-edge NATIVE-STATUS.md)
    rc=0
    grep -qaF cfm_stats "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's edge config (no cfm_stats): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # and what the daemon is told with a solved challenge (cfm-edge NATIVE-FLOW.md, step 6)
    rc=0
    grep -qaF cfm_tls_stamp "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's edge config (no cfm_tls_stamp): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
    # and cPanel's ports, whose listeners name cfm_flow panel (cfm-edge NATIVE-PANEL.md, P2)
    rc=0
    grep -qaF cfm_panel_solved_v1 "$EDGE_BIN" || rc=$?
    [ "$rc" -ne 1 ] || die "$EDGE_BIN is too old for this CFM's panel listeners (no cfm_flow panel, or no cfm_flow solved): upgrade cfm-edge, then run this again; nothing in $EDGE_CONF_DIR was changed"
}

adopt_cfm_edge() {
    [ -x "$EDGE_BIN" ] || die "$EDGE_BIN not found"
    require_own_store
    mkdir -p "$EDGE_CONF_DIR"
    take_deploy_lock
    # A stage an earlier run left behind (killed with SIGKILL): ours only.
    find "$EDGE_CONF_DIR" -maxdepth 1 -type d -name '.cfm-install.*' -exec rm -rf -- {} + 2>/dev/null || true

    STAGE="$(mktemp -d "$EDGE_CONF_DIR/.cfm-install.XXXXXX")"
    local f
    for f in trusted_proxies.conf challenge_waf_bypass.conf; do
        [ -f "$CFM_CONFIGS/$f" ] || die "packaged sidecar missing: $CFM_CONFIGS/$f"
        install -m 0644 -o root -g root "$CFM_CONFIGS/$f" "$STAGE/$f"
    done
    # The rendered file names its LIVE path, as the package deploy renders it.
    render_panel_listener_template "$EDGE_CONF_DIR/cfm-panel-listeners.conf" >"$STAGE/cfm-panel-listeners.conf"
    chmod 0644 "$STAGE/cfm-panel-listeners.conf"

    # The main config is copied ONCE: the bytes tested below are the bytes
    # committed (a cfm upgrade may rewrite $EDGE_SRC_CONF meanwhile).
    install -m 0644 -o root -g root "$EDGE_SRC_CONF" "$STAGE/nginx.conf"
    grep -qxF "$EDGE_ADOPT_MARKER" "$STAGE/nginx.conf" || die "$EDGE_SRC_CONF lost its adoption line; nothing changed"

    # The tested copy: that config with its sidecar includes pointed at the
    # stage. Every sidecar include must have been redirected, or the test
    # would read the live (old) sidecar instead.
    local sed_args=()
    for f in "${EDGE_SIDECARS[@]}"; do
        sed_args+=(-e "s|include $EDGE_CONF_DIR/$f;|include $STAGE/$f;|")
    done
    sed "${sed_args[@]}" "$STAGE/nginx.conf" >"$STAGE/nginx.conf.test"
    for f in "${EDGE_SIDECARS[@]}"; do
        grep -qF "include $STAGE/$f;" "$STAGE/nginx.conf.test" \
            || die "CFM's cfm-edge config does not include $EDGE_CONF_DIR/$f; nothing changed"
        if grep -qF "include $EDGE_CONF_DIR/$f;" "$STAGE/nginx.conf.test"; then
            die "could not redirect every include of $EDGE_CONF_DIR/$f for the test; nothing changed"
        fi
    done

    snapshot_edge_logs
    log "Testing CFM's cfm-edge config with the new sidecars (staged)"
    if ! edge_test -c "$STAGE/nginx.conf.test"; then
        drop_test_created_logs
        die "config test FAILED (above): nothing in $EDGE_CONF_DIR was changed"
    fi

    # Commit: back up what is there, then renames only (same filesystem: no
    # copy can fail half-way, a reader never sees a half-written file), the
    # main config last.
    local ts
    ts="$(date -u +%Y%m%d-%H%M%S)"
    if [ -f "$EDGE_MAIN_CONF" ]; then
        if [ ! -e "$EDGE_MAIN_CONF.pre-cfm" ]; then
            cp -p "$EDGE_MAIN_CONF" "$EDGE_MAIN_CONF.pre-cfm"
            log "Backed up the package's $EDGE_MAIN_CONF -> $EDGE_MAIN_CONF.pre-cfm"
        elif ! cmp -s "$EDGE_MAIN_CONF" "$STAGE/nginx.conf"; then
            cp -p "$EDGE_MAIN_CONF" "$EDGE_MAIN_CONF.cfm-install.$ts"
            log "Backed up $EDGE_MAIN_CONF -> $EDGE_MAIN_CONF.cfm-install.$ts"
        fi
    fi
    for f in "${EDGE_SIDECARS[@]}"; do
        mv -f "$STAGE/$f" "$EDGE_CONF_DIR/$f"
        log "Installed $EDGE_CONF_DIR/$f"
    done
    mv -f "$STAGE/nginx.conf" "$EDGE_MAIN_CONF"
    release_deploy_lock

    if ! edge_test -q; then
        drop_test_created_logs
        die "the installed $EDGE_MAIN_CONF fails its config test (it passed staged): do not reload or restart cfm-edge until 'cfm-edge -t' passes"
    fi
    drop_test_created_logs
    log "Adopted: $EDGE_MAIN_CONF is CFM's config (CFM upgrades keep it current from now on)"
}

# The edge proxies every web request to the origin from 127.0.0.1; `cfm realip
# fix` makes the origin trust it (docs/origin-real-ip.md). Never fatal.
ensure_origin_realip() {
    if [ "${CFM_SKIP_REALIP:-0}" = "1" ]; then
        log "Origin real-IP: skipped (CFM_SKIP_REALIP=1); run 'cfm realip fix' later"
        return 0
    fi
    if ! command_exists cfm; then
        warn "Origin real-IP: cfm is not on PATH; run 'cfm realip fix' later"
        return 0
    fi
    local rc=0
    cfm realip fix || rc=$?
    [ "$rc" -eq 0 ] || warn "Origin real-IP: not set automatically (see above); check with 'cfm realip'"
    return 0
}

# The IPv6 listen decision (EDGE_LISTEN_V6, on by default; docs/edge-ipv6.md)
# for cfm-edge ONLY, as `prepare`: render's decision (the default included),
# so it writes or removes cfm-edge's IPv6 listen files and config-tests them,
# but it never reloads anything; the files apply when the operator starts
# cfm-edge. A `render` reloads a running edge, and `prestart` writes nothing
# new under the default (check_install_edge.sh refuses both). An older script
# without `prepare` is left alone (IPv4 only until the package's own run).
# Never fails the install.
ensure_edge_listen_v6() {
    local script=/usr/share/cfm/scripts/cfm-edge-listen-v6.sh
    if [ ! -f "$script" ]; then
        warn "Edge IPv6 listen: $script missing; IPv4 only until the cfm package runs it"
        return 0
    fi
    if ! grep -q '|prepare|' "$script"; then
        warn "Edge IPv6 listen: $script predates 'prepare'; IPv4 only for now (upgrade cfm, then: sh $script render cfm-edge)"
        return 0
    fi
    snapshot_edge_logs
    CFM_EDGE_ENGINES="cfm-edge|$EDGE_BIN|$EDGE_CONF_DIR|$EDGE_MAIN_CONF" sh "$script" prepare cfm-edge || true
    drop_test_created_logs
    return 0
}

# The country and ASN table decides at the edge by default (cfm-edge
# NATIVE-GEO.md): `cfm edge geo default` writes its drop-in where nothing was
# decided and config-tests it; it never reloads, so it applies when the operator
# starts or reloads cfm-edge. An older cfm without it is left alone. Never
# fails the install.
ensure_edge_geo() {
    command_exists cfm || { warn "Geo table: cfm is not on PATH; run 'cfm edge geo default' later"; return 0; }
    if ! cfm edge geo --help 2>/dev/null | grep -q 'on|off|default'; then
        return 0
    fi
    snapshot_edge_logs
    cfm edge geo default || warn "Geo table: not turned on (see above); check with 'cfm edge geo'"
    drop_test_created_logs
    return 0
}

# The native WAF engine decides CFM's rules by default (cfm-edge NATIVE-WAF.md):
# `cfm edge waf default`, on the same terms.
ensure_edge_waf() {
    command_exists cfm || { warn "Native WAF: cfm is not on PATH; run 'cfm edge waf default' later"; return 0; }
    if ! cfm edge waf --help 2>/dev/null | grep -q 'on|off|default'; then
        return 0
    fi
    snapshot_edge_logs
    cfm edge waf default || warn "Native WAF: not turned on (see above); check with 'cfm edge waf'"
    drop_test_created_logs
    return 0
}

# ─────────────────────────────────────────────────────────────────────────────
# Report: the switch and the way back, for the engine running now
# ─────────────────────────────────────────────────────────────────────────────

# openresty is no longer supported (2026-12-13), but stays listed here as the
# edge a node may still be switching FROM: the package deploy's warning sends
# such a node to this script, and the steps below name it for the switch and
# the rollback.
active_edges() {
    local u
    for u in openresty cfm-edge; do
        if systemctl is-active --quiet "$u.service" 2>/dev/null; then
            printf '%s\n' "$u"
        fi
    done
    return 0
}

# Does cfm-edge itself hold :9080 (and not just the placeholder's :9099)?
cfm_edge_serves() {
    command_exists ss || return 1
    ss -Hltnp 'sport = :9080' 2>/dev/null | grep -q '"cfm-edge"'
}

print_next_steps() {
    local edges old n
    edges="$(active_edges)"
    n="$(grep -c . <<<"$edges" || true)"
    edges="$(tr '\n' ' ' <<<"$edges" | sed 's/ *$//')"
    old="$(active_edges | grep -vx 'cfm-edge' | head -1 || true)"

    # The report's own config test (below) creates logs too.
    snapshot_edge_logs
    cat <<EOF

===========================================================================
  cfm-edge PREPARED (the live edge was not touched)
===========================================================================
  Package:      $(installed_cfm_edge | grep . || echo "?")
  Config:       $EDGE_MAIN_CONF (CFM's; the package's copy: $EDGE_MAIN_CONF.pre-cfm)
  Config test:  $(edge_test -q >/dev/null 2>&1 && echo passed || echo "FAILED: run $EDGE_BIN -t")
  Active units: ${edges:-none}
EOF
    drop_test_created_logs

    if [ "${n:-0}" -gt 1 ]; then
        cat <<'EOF'

WARNING: more than one edge unit is active. Only one may hold :9080/:9043;
check `ss -ltnp | grep -E ':(9080|9043)\b'` before anything else. A cfm-edge
started with the package's placeholder listens on 127.0.0.1:9099 only.
EOF
    fi

    if [ -z "$old" ] && [ "$edges" = "cfm-edge" ] && cfm_edge_serves; then
        cat <<'EOF'

cfm-edge is already the live edge; reload it to apply the new config (and
any IPv6 listen change), then check the IPv6 listen decision:

    systemctl reload cfm-edge
    sh /usr/share/cfm/scripts/cfm-edge-listen-v6.sh status
EOF
        return 0
    fi

    # The steps in the words this cfm knows: `cfm edge` when it has it (a bare
    # `cfm edge panel on` re-uses the mode and priority panel DNAT had), else
    # `cfm dnat` (this script can run from a checkout on a node whose cfm is
    # older). Reading the help changes nothing.
    if command_exists cfm && cfm edge help >/dev/null 2>&1; then
        steps_edge "$old"
    else
        steps_dnat "$old"
    fi
}

steps_edge() {
    local old="$1"
    cat <<'EOF'

Nothing below has been run: every step is yours.

1) Take the edge out of the path first (the sites are served by the origin
   directly meanwhile, without WAF/challenge). Note what is on first:

    cfm edge                # engine, web + panel DNAT (mode, priority), IPv6, origin
    cfm edge off
    cfm edge panel off      # only if panel DNAT was on

EOF
    steps_switch "$old"
    if [ -n "$old" ]; then
        cat <<EOF
3) When YOU are satisfied (nothing here runs it), put the edge back in the path:

    cfm edge on
    cfm edge panel on       # only if it was on (it re-uses its mode and priority)

4) Once it serves well, make it survive a reboot:

    systemctl disable ${old} && systemctl enable cfm-edge

ROLLBACK (back to ${old}), at any point:

    cfm edge off            # (and cfm edge panel off)
    systemctl stop cfm-edge && systemctl start ${old}
    systemctl disable cfm-edge && systemctl enable ${old}   # if step 4 ran
    cfm edge on             # (and cfm edge panel on)
EOF
    else
        cat <<'EOF'
3) When YOU are satisfied (nothing here runs it), put the edge in the path,
   and make it survive a reboot:

    cfm edge on
    cfm edge panel on       # if the panel ports go through the edge
    systemctl enable cfm-edge
EOF
    fi
}

steps_dnat() {
    local old="$1"
    cat <<'EOF'

Nothing below has been run: every step is yours.

1) Take the edge out of the path first (the sites are served by the origin
   directly meanwhile, without WAF/challenge). Note what is on first:

    cfm dnat                    # web DNAT (80/443)
    cfm dnat cpanel             # panel DNAT: on/off and the installed priority
                                # (the mode it prints is not the one it was
                                # enabled with: note yours, e.g. from cfm.conf)
    cfm dnat off
    cfm dnat cpanel off         # only if panel DNAT was on

EOF
    steps_switch "$old"
    if [ -n "$old" ]; then
        cat <<EOF
3) When YOU are satisfied (nothing here runs it), put the edge back in the path:

    cfm dnat on
    cfm dnat cpanel on --mode <as before> --priority <as before>   # only if it was on

4) Once it serves well, make it survive a reboot:

    systemctl disable ${old} && systemctl enable cfm-edge

ROLLBACK (back to ${old}), at any point:

    cfm dnat off                # (and cfm dnat cpanel off)
    systemctl stop cfm-edge && systemctl start ${old}
    systemctl disable cfm-edge && systemctl enable ${old}   # if step 4 ran
    cfm dnat on                 # (and cfm dnat cpanel on --mode/--priority as before)
EOF
    else
        cat <<'EOF'
3) When YOU are satisfied (nothing here runs it), put the edge in the path,
   and make it survive a reboot:

    cfm dnat on
    cfm dnat cpanel on --mode <as before> --priority <as before>   # if the panel ports go through the edge
    systemctl enable cfm-edge
EOF
    fi
}

# Step 2, the unit swap: the same whichever command name the steps use.
steps_switch() {
    local old="$1"
    if [ -n "$old" ]; then
        cat <<EOF
2) Switch ${old} -> cfm-edge (both bind :9080/:9043 and the panel ports):

    systemctl stop ${old}
    systemctl restart cfm-edge                     # restart: also replaces a placeholder run
    systemctl status cfm-edge --no-pager
    ss -ltnp | grep -E ':(9080|9043)\\b'           # owner "cfm-edge"
    curl -skI https://127.0.0.1:9043/ -H 'Host: <a site on this node>'
    tail -f /var/log/cfm-edge/error.log

EOF
    else
        cat <<'EOF'
2) No other edge is running. Start cfm-edge and check it:

    systemctl restart cfm-edge                     # restart: also replaces a placeholder run
    systemctl status cfm-edge --no-pager
    ss -ltnp | grep -E ':(9080|9043)\b'            # owner "cfm-edge"

EOF
    fi
}

main() {
    need_root
    require_supported_os
    require_cfm
    install_cfm_edge_package

    ensure_cfm_user_exists
    ensure_cfm_temp_dirs
    create_default_certs_if_missing
    validate_shared_lua_runtime
    check_lua_token_files
    ensure_cache_dirs

    adopt_cfm_edge
    ensure_origin_realip
    ensure_edge_listen_v6
    ensure_edge_geo
    ensure_edge_waf

    print_next_steps
    log "Done"
}

main "$@"
