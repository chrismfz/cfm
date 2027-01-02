# CLAUDE.md

Guidance for AI agents (and humans) working in this repository. Keep it
current: when a build step, guardrail, or hard-won lesson changes, update
the relevant section here so we don't relearn it the hard way.

---

## 1. What CFM is

CFM (Configurable Firewall Manager) is a **single Go daemon** providing
defence-in-depth across five layers, from the HTTP edge down to the kernel:

| Layer | What it does | Code |
|---|---|---|
| **Challenge engine** | interactive proof-of-work / JS challenge | `internal/webdetector`, `configs/lua/cfm_clearance.lua` |
| **WAF** | OWASP-inspired request filtering, in-path via edge proxy | `configs/cfm-waf.rules` (what a rule matches and does, run and judged by cfm-edge's engine), `configs/lua/cfm_waf.lua` (asks it), `internal/webdetector` |
| **Web detector** | log-driven L7 behavioural scoring → block/challenge | `internal/webdetector`, `internal/detectors` |
| **nftables firewall** | L3/L4 enforcement, autoblock, rate/conn limits | `internal/firewall` (`nft/` exec + `nftlib/` netlink) |
| **cfm-lsm** | CO-RE BPF LSM behavioural detection at syscall boundary | `internal/lsm` |
| **kernsec** | KSPP-grade kernel-surface hardening (sysctls, boot args, modules) | `internal/kernsec` |

The in-path edge proxy is **cfm-edge** (`chrismfz/cfm-edge`: nginx.org nginx
+ the OpenResty Lua set, `/usr/sbin/cfm-edge`, `/etc/cfm-edge`,
`/var/log/cfm-edge`), on every CFM node that runs an edge since 2026-11 (an
rpm for EL 8/9/10 and, since 2026-11-28, the same files as a .deb for Debian
12+ / Ubuntu 22.04+; `install-edge.sh` installs either). It is the only
edge: **Angie** and **OpenResty** support were removed on 2026-12-13 (no fleet
node ran either). `configs/cfm-edge.conf` is the edge config's source (it was
rendered from `openresty.conf` before). The package deploy warns loudly on a
node that still has an Angie or OpenResty binary and deploys nothing to it.

**cfm-edge only (2026-12-13).** "Stock OpenResty / lua-nginx-module cannot
do it" is no longer a reason to reject or defer an idea: cfm-edge can carry C
patches, nginx modules (C or Rust) and edge-side state. The ideas set aside
for that reason and the rules for edge patches are in `docs/ROADMAP.md` §9f.
A feature that needs a cfm-edge patch must degrade to "not reported" on an
older cfm-edge, never break it. The edge's `[webdetector]` keys are
`EDGE_SOCK` / `EDGE_TOKEN` / `EDGE_OK_IP_TTL` / `EDGE_BRIDGE_TRACE`; their
old `OPENRESTY_*` names are still read (`detconf.EdgeKey`, the new name wins
in one file), and stock keeps the `OPENRESTY_SOCK` / `OPENRESTY_TOKEN` lines
for a rollback to an older binary.

**Moving edge Lua into cfm-edge, step by step (operator, 2026-12-16).** The
direction is to move pieces of the edge Lua into cfm-edge: a Rust module
(`ngx_cfm`), a C module or an nginx patch. The reasons are security,
stability and independence from the Lua stack; speed counts only when it is
measured (the edge Lua is ~1.1 core fleet-wide, `docs/ROADMAP.md` §9f). One
piece at a time, never a big-bang rewrite:
- the native code ships off by default or shadow next to the Lua, which
  still decides;
- both run the same fixture, and their live readings are compared on a
  canary;
- then the native code decides, with the Lua as the fallback for an older
  cfm-edge;
- the Lua goes only once every node runs a cfm-edge that carries the
  replacement.

When it goes, the same change writes its record to `edge-native/NNNN-name/`:
- the removed Lua verbatim, with the commit it was taken from;
- what it did, and where and how the native code does it now;
- the rollback steps, and the tests.

`edge-native/README.md` holds the template. That folder is a deliberate
exception to the docs policy (§7): it is the one place that says how to put
a piece of Lua back. Nothing in it is packaged or run.

While a piece moves (stages 1 to 3), it is findable from both sides, so a
session working on tells, signals or rules never reads a value from the
wrong place:
- a `NATIVE:` note at the Lua that moves (`grep -rn 'NATIVE:'
  configs/lua`) says where it goes, the stage, what still decides and what
  stays in Lua;
- the doc that defines the reading names its source and stage;
- a row in `edge-native/README.md` "In flight".

Each stage updates all three in the same change.

`README.md` is the short overview (install, config files, feature tour with
links); the reference for each subsystem is its doc under `docs/` (§7).

---

## 2. Build / test / run

```bash
make setup          # first-time: go mod tidy
make build          # builds ./bin/cfm  (runs verify-bpf-bindings first)
make run            # build + run
make lua            # syntax-check configs/lua/*.lua
make test-lua       # Lua unit tests under scripts/tests/*_test.lua
make test-js        # cfm-admin JS unit tests (node --test; e.g. webdet/rules-model.test.js mirrors traffic_rules.go)
make release        # bpf + deb + rpm (contributors; needs clang + libbpf-dev for `bpf`)
```

There is no monolithic `make test`. Run the Go suite directly:

```bash
go test -race ./...
```

### Firewall engines and nft rules

The history behind each rule below is in the code comments it names.

- **Engine selection.** The `CFM_FIREWALL_ENGINE` line in `cfm.conf`
  (`FIREWALL_ENGINE` sets the same field; the later line wins), overridden by
  the `CFM_FIREWALL_ENGINE` env var: `nft` (default, exec-based) or `nftlib`
  (netlink, zero-fork set/feed writes). The daemon AND the one-shot CLI resolve
  it the same way (`cmd/cfm/engine.go`). Set it in `cfm.conf`, never via
  `systemctl set-environment`: the CLI can't see a daemon-only env var (an
  nftlib node's `cfm dnat on` once ran the exec backend, and the daemon then
  duplicated its untagged redirect).
- **nftlib must never read `inet cfm input` over netlink.** google/nftables
  v0.3.0 fails the whole dump on the `ct original …` match every DNAT accept
  carries, so those accepts are nft text on both backends (the cPanel ones in
  one shared implementation, `internal/firewall/panel_dnat_accepts.go`).
- **The ports policy is ONE `nft -f` transaction** (TCP_IN/UDP_IN/TCP_OUT/
  UDP_OUT, debug ports, portscan tracking, the output loopback accept), planned
  by `firewall.PortsPolicyScript` for both engines; the separate runs it
  replaced left the input chain without a default drop on every apply. Don't
  add a ports-policy rule or set write outside that planner, and match rules by
  their exact printed key, never by substring: nft prints `timeout 60s` as
  `1m` (`NFTDuration`), and `"%ds"` re-added the portscan rules on every apply.
- **DNAT accepts in that chain: keep what is in place, insert before delete,
  a delete is best effort** (`EnsurePanelDNATAccepts`; `EnsureInputAccepts`
  for the web ones, which also keeps the old-port accepts until DNATOn has
  moved the redirect). A reload must not change a handle: delete-and-re-add on
  every reload dropped DNAT'd connections, and the live test pins it.
- **TTL bans live only in nft** (timed elements of `block_v4`/`block_v6`, and
  `block_v6_clients` for an IPv6 client's automatic /64 ban;
  `cfm.deny` is permanent-only and must never take one). Nothing on a restart
  or upgrade may empty the `inet cfm` table (an rpm `%post` `cfm disable` once
  freed every TTL-banned attacker). For what still does (reboot, `cfm reset`,
  `cfm disable`), `internal/ttlban` persists them to
  `/var/lib/cfm/ttlbans.json` and restores them after EnsureBase. A new unblock
  path (not an allow: the block element stays under an allow) calls
  `ttlban.Forget` next to `edgeban.Unban`, or a restart resurrects the ban.
  It also calls `proxyipfilter.GraceUnblocked` before it lifts the ban, or the
  detector bans the client again within minutes (`docs/ignore-list.md`).
  `cfm flush` is the intended clear. Details (the lost-bans heuristic, the
  `.flushed` marker): `docs/DETECTORS.md` "TTL bans across a restart".
- **A feed set is replaced in ONE transaction** (`ReplaceSetFlushAdd`, both
  engines: one `nft -f` script / one netlink batch holding the flush and every
  add); as a flush plus batches, the unions the base rules drop on
  (`block_ext_v4_hosts`, …) sat empty, then partial, on every hourly apply.
  Don't split a replace into transactions again: nftlib's `setWriteChunk` is
  about messages, not transactions. The batched write is only the logged
  fallback for a batch too large for the socket buffer (plus the engine cases
  named at `ReplaceSetFlushAdd` in `nft/nft.go` and `nftlib/bulk.go`); any other
  refusal keeps the old content. Skip-if-unchanged also asks the kernel for one
  element (`internal/firewall/setprobe`), because the CLI can empty the table
  behind the daemon's back; the same probe answers IP lookups
  (`setprobe.Lookup`, via `ipquery.FindMany`), and an interval-boundary answer
  the 4.18 kernel can get wrong is reported as ambiguous (the caller dumps).
- **Some nft CLI runs load every set element of the table first**: `list
  tables`, `list table`, `list sets` (without `-t`), `list counters`, `list
  chain <chain>` (with or without `-t`, even for an absent chain), and `add
  element` next to a large interval set. It bites on EL8's nft 1.0.4:
  measured 2026-11-22 on the fleet's EL8 nodes (26k–85k `block_v4`, 307k feed
  hosts), idle, `list tables` 3.3–12.3 s, `list chain` 4–12 s and `list
  counters` 3.9–11 s, while `list chains inet` and `-j list set <one>` took
  3–10 ms. EL9/EL10 (nft
  1.0.9 / 1.1.5) answered all of them in ms with the same sets; nft 0.9.x
  loads the cache on every `list`. The exec
  EnsureBase once ran one per self-set statement, which held the bridge and
  ingest sockets 28.9 s on a restart. EnsureBase also re-ran every minute or
  two on the EL8 nodes: its `list tables` existence probe ran past its 5 s
  deadline (12 s on mars; the wait for one of the 4 nft slots counts too) and
  the timeout read as "no table"; each re-run whose input-chain read failed
  added every base rule again (~268 copies of each on mars). Probe with `list
  chains inet` (`probeTable`, `chainExists`, `cfmChains`), find set names
  with `-t list sets` (`ListSetsJSON`, `firewall.SetNamesInTable`), ask an
  address's membership by kernel lookup (`LookupSetElems` / `HasElem`, both
  engines), never `nft get element` (3–14 s per fleet feed set on orion's
  nft 1.0.4, 2026-11-26: an unblock took 8–28 s), and read counters
  over netlink (`internal/firewall/nlcounters`: the per-tick flood dump's
  `list counters` took 2.8–18.5 s on EL8, the netlink dump 0.3–1.2 ms;
  `flood_counters_cost_test.go` pins it); the daemon's repairs
  (EnsureBase from the tick loop, a flush, a delete) act only on
  `tableAbsent`, never on `tableUnknown` (on nftlib: an error marked
  `errTableAbsent`, the kernel's ENOENT to GETTABLE, via
  `repairIfTableAbsent`; the one-shot CLI still runs
  EnsureBase when `tableExists` is false, which is safe but not cheap); an unread chain is never taken for an empty one (no rule is
  added blind), and never for a full one either: when the chain list failed
  too, the chain was declared blind and may be new and empty (policy accept),
  so EnsureBase FAILS (the daemon's start fails and systemd retries it)
  rather than report success with no allow/block rule and nothing to repair
  it. "Is this base rule there?" is `ChainRules.Present`: a rule inside
  another BASE rule does not count (the plain block drop inside its
  `ct state established,related …` twin, which drops only open connections,
  read present and was never re-added); `Has`'s substring match stays for
  everything else. A missing early rule on a chain that holds the rest goes
  right after the nearest early rule above it that is listed
  (`ChainRules.EarlyAnchorHandle`, both engines), never at position 0: at the
  top, a re-added drop would beat the allow accepts (live:
  `-run LiveNFTRestoresAPlainDrop`, both engines). The ports policy's two chain reads and its transaction get
  `firewall.PortsPolicyNFTTimeout` (30 s) on both engines, and the
  output chain is read only when the chain listing has it
  (`PortsPolicyReads.Chains`; `nft/ports_cost_test.go`). The DNAT accepts'
  read of the input chain (web + panel, `NFTTextOps.ListInput`) gets
  `firewall.InputAcceptsNFTTimeout` (30 s), never `ListChainText`'s 5 s
  diagnostic deadline: that failed `cfm edge on` on virgo mid-upgrade and
  left the web DNAT off (`TestInputAcceptsRead_UsesItsBudget`, both
  engines). A timed-out read is marked `context.DeadlineExceeded` and never
  taken for a missing chain (no second read), and nftlib runs these CLI reads
  under `dnatMu`, never `b.mu`, which every ban waits on
  (`TestInstallDNATRules_AcceptsReadRunsOutsideTheLock`). Compare before you
  write (`firewall.SameSetElems`), and put a write in one script. `ensurebase_cost_test.go` pins EnsureBase's profile,
  the unknown probe and the dedupe (live: `-run LiveNFTDedupe`).
- **An automatic ban never reads the whole set.** Every detector ban is a
  one-address `AddBlockBatch` (never-shorten); its read goes through
  `firewall.ReadHostElems`, which asks the kernel for just those addresses
  (`setprobe.HostProbe`, a netlink get each) up to `HostProbeMax` and dumps
  only above it or when a get fails. With a dump per ban, 50k 7d WAF bans
  took the daemon to 8–15 % CPU on EL8 (2026-11-24). The same goes for any
  per-ban write that is O(set): the edge ban file is coalesced
  (`edgeban.Store.SetSaveDelay`, flushed on a stop signal), and the
  proxied-client filter takes the ban sets from the edge ban reconcile's read
  (`proxyipfilter.SetLocalBans`) instead of dumping them every minute. An
  interval get on 4.18 (EL8) carries no timeout: the IPv6 /64 path asks the
  probe only whether the /64 exists (`setprobe.IntervalHas`) and dumps for
  its time left. `firewall_selftest` `host_probe` counts the fallbacks. Live:
  `-run 'LiveNFTHostTimes|LiveNFTIntervalHas|LiveNFTExtendBlock|LiveNFTBanPlansFromTheProbe'`.
- **A base input rule added after the rest needs an anchor.** Both engines'
  EnsureBase insert a missing early rule at position 0 and append a missing
  late one: on a node's existing chain a new drop would land above the self /
  allow accepts (or below the ports policy's accepts). List it in
  `firewall.BaseRuleAnchors` (rule + the rule it follows): a missing one is
  then added right after its anchor (`add rule … position <handle>`), and the
  live `LiveNFTClientSlash64` test pins the upgrade case.
- **The base input rules are ONE list for both engines**
  (`internal/firewall/base_rules.go`: `BaseEarlyRules`, `BaseLateRules`,
  `BaseFloodJump`, and `BaseDedupeExprs`, every one but the ports policy's
  established accept). Each EnsureBase deletes every extra copy of each
  (top-most kept) in one transaction, through nft text on nftlib too; the
  parity pins are `TestEnsureBase_DedupeParity` / `TestApplyBaseInputRules_DedupeParity`
  (one fixture, `bantest.DuplicatedBaseChain`) and live `-run LiveNFTDedupe`
  on both engines.
- **The IPv6 fragment guard is its own table, before defrag.**
  `ip6 cfm_frag6_guard` (`internal/firewall/frag6guard`, `FRAG6_GUARD`,
  default on) drops IPv6 fragments with an extension header in front of the
  Fragment header at prerouting -450, before `nf_defrag_ipv6` (-400): the
  CVE-2026-139281 mitigation for unpatched kernels. Every `inet cfm` chain
  runs after reassembly, so a pre-defrag rule can never live there. The
  daemon reads it over netlink only; after its first install it never writes
  on a failed read, and a guard still not current right after a write is
  left ("stuck") until its state changes, never rewritten every minute. Live:
  `-run LiveNFTFrag6Guard` (its packet half needs a kernel with IPv6;
  `docs/frag6-guard.md`).
- **The ICMP error guard is its own table too, on the input hook.**
  `ip cfm_icmp_err_guard` (`internal/firewall/icmperrguard`, `ICMP_ERR_GUARD`,
  default on) drops ICMP errors that quote 127.0.0.6: the CVE-2026-157840
  ("ConfusedTCP") mitigation. `ct state invalid drop` in `inet cfm input`
  takes them already, but below the allow sets, whose addresses can be
  spoofed. Never move it to prerouting before defrag: a fragmented error
  passed there. Both guards are a `guardtable.Guard` (install, repair,
  "stuck", removal); a third one is a new `Guard` value, never a copy of that
  code. Live: `-run LiveNFTICMPErrGuard` (`docs/icmp-err-guard.md`).
- **SMTP_BLOCK is one shared plan, one transaction** (`firewall.SMTPBlockScript`,
  both engines): off removes what it owns, and the nftlib engine's old bare
  `drop` (every outgoing packet) is gone. Its SMTP_ALLOWLOCAL accept reads
  `self_v4`/`self_v6`, which the daemon re-syncs every minute
  (`firewall.SelfSetSyncer`): written only at start, an address that came up
  late (the 2026-12-08 power cut) stayed out until a restart. Live:
  `-run LiveNFTSMTPBlock` (both engines).
- **A change here gets a live run in an isolated netns** (the fleet's kernels,
  4.18 and 5.14, are older than a dev box's):
  `unshare -rn env CFM_NFT_INTEGRATION=1 go test -p 1 ./internal/firewall/... -run 'LiveNFT|ApplyPortsPolicyIsAtomic'`;
  TTL bans `-run LiveNFTTTLBans` (both engines); feed replace
  `-run LiveNFTFeedReplace` (both engines) as real root in a netns
  (`unshare -n`), because under `unshare -r` the socket buffer is capped at
  `wmem_max`.

---

## 3. CI gates — these MUST pass before pushing

CI (`.github/workflows/security.yml`) is the source of truth. Mirror it
locally before you push; a green diff that fails one of these wastes a round-trip:

```bash
go vet ./...
go build ./...
./scripts/tests/check_test_isolation.sh arm      # record CFM's system dirs before the Go tests (see §5)
go test -race ./...
./scripts/tests/check_test_isolation.sh verify   # fail if the Go tests wrote any of them
make lua
make test-lua
make test-js                                     # node --test on internal/webui/static/assets/**/*.test.{js,cjs}
./scripts/tests/check_cli_transport.sh          # CLI transport guardrail (see §5; needs ripgrep)
./scripts/tests/check_cfm_clearance_require.sh   # Lua clearance module load check
./scripts/tests/check_bypass_list.sh             # challenge_waf_bypass.conf + trusted_proxies.conf bounds + generator tests
./scripts/tests/check_logrotate_coverage.sh      # every CFM log path is rotated (see §5)
./scripts/tests/check_origin_ka_config.sh        # the origin's connections: never kept, on 80 and 443 (keepalive 0, proxy_ssl_session_reuse off)
./scripts/tests/check_edge_peer_header.sh        # every edge proxy_pass block sets X-CFM-Peer $realip_remote_addr (a client's is never passed through)
./scripts/tests/check_nginx_cfm_realip.sh        # nginx-cfm.conf's TSV log takes X-Real-IP only from the edge on loopback (real nginx)
./scripts/tests/check_shared_lua_layout.sh       # installer CFM_LUA_MANIFEST == configs/lua/*.lua (see §5)
./scripts/tests/check_package_lua_delivery.sh    # Lua ships ONLY as /var/lib/cfm/lua/*, package-owned (see §5)
./scripts/tests/check_package_proxy_config_deploy.sh # upgrade tests new edge sidecars staged (-T, real nginx); a failed run leaves the live dir untouched
./scripts/tests/check_edge_listen_v6.sh          # edge IPv6 listen: script <-> conf ports/glob includes, default (script = Go) + EDGE_LISTEN_V6, the decision, deploy hook
./scripts/tests/check_install_edge.sh            # install-edge.sh prepares only: no systemctl switch / cfm dnat, adoption line = deploy's, -t before install
./scripts/tests/check_rpm_spec_macros.sh         # no unescaped %macro in rpm spec comments + build-dated top %changelog entry (see §5)
./scripts/tests/check_cpanel_reseller_page.sh    # the resellers' page in WHM comes with the plugin, on an upgrade too
./scripts/tests/check_deb_config_seed.sh         # the .deb ships no dpkg conffile; postinst seeds /etc/cfm like %config(noreplace) (see §5)
./scripts/tests/check_site_cache_config.sh       # Site Cache bypass-by-default: every proxy_cache location gated on $cfm_cache_skip (see §6)
./scripts/tests/stamp_changelog_test.sh          # CHANGELOG date-stamper (make release) regression test
./scripts/tests/release_notes_test.sh            # release-notes extractor (make release) regression test
python3 scripts/tests/waf_rule_ledger_test.py    # /waf-review's node reader (scripts/waf_rule_ledger.py)
./scripts/tests/check_preflight_parity.sh        # this block + /preflight list == what security.yml runs
./scripts/tests/check_changelog_entry.sh         # CHANGELOG structure (locally); per-PR "code changed → needs entry" runs in CI
```

The per-PR gate is `security.yml`'s **build-test** job (the block above) plus a
tiny **changelog** job: it asserts `CHANGELOG.md` keeps a single,
correctly-placed `## [Unreleased]` heading (the date-stamper's invariant) and
fails a PR that changes runtime code without an `[Unreleased]` entry (escape
hatches: `[skip changelog]` in the PR title/body, or a `no-changelog` label;
docs/tests/CI-only PRs are exempt). **CodeQL + govulncheck** are advisory and
run weekly + on manual dispatch (`codeql.yml`, "Weekly Security Scans"), not
per PR: dispatch one before a release or after a risky merge, and treat its
alerts as real (it caught a reflected XSS on the challenge page). gosec and
Semgrep were dropped (CodeQL covers the same ground).

---

## 4. Repository map

```
cmd/cfm/            # binary entrypoint (main.go) + auth CLI
internal/           # all daemon logic, one package per concern:
  firewall/         #   nft/ (exec) · nftlib/ (netlink) · autoblock/ · selfip/
  webdetector/      #   L7 detection, challenge, WAF wiring, history
  detectors/        #   ssh/exim/dovecot/ftp/mysql/cpanel/modsec/health/...
  lsm/              #   cfm-lsm BPF LSM subsystem
  kernsec/          #   kernel hardening (KSPP sysctls, modules, boot args)
  apiserver/        #   HTTP API server
  webui/            #   embedded /cfm-admin UI (embed.go + static/)
  panelauth/        #   cPanel/WHM auth broker (scoped tokens) — see §6
  authstore/        #   auth/session/token storage
  clihttp/          #   the ONLY sanctioned HTTP transport for CLI runtime (§5)
  config/ detectorscfg/ ...  # config parsing
  sslcollector/     #   cert discovery + unix-socket API for the edge proxy
  ... (~45 packages total; `ls internal/` for the full list)
configs/            # REFERENCE configs (packaged to /usr/share/cfm/configs/)
  lua/              #   in-path Lua: cfm, cfm_clearance, cfm_waf, ...
  cfm-edge.conf     #   the edge config (deployed to /etc/cfm-edge)
plugins/cfm-plugin-cpanel/   # cPanel plugin (install/uninstall, templates, lib)
packaging/          # debian/ + rpm/ build assets
docs/               # design docs, runbooks, checklists (see §7)
scripts/tests/      # CI guardrail scripts + Lua tests
```

Config model: **reference** configs ship under `configs/` →
`/usr/share/cfm/configs/`; **live** configs are edited under `/etc/cfm/`.
Runtime/generated artifacts (incl. rendered Lua) live under `/var/lib/cfm/`.

---

## 5. Conventions & guardrails (enforced)

- **CLI HTTP goes through `internal/clihttp`.** Direct `net/http` calls in
  CLI runtime code are rejected by `check_cli_transport.sh`. The only escape
  is an inline `clihttp-exception: <reason>` comment on the same line — use
  it sparingly and justify it.
- **A help word never runs a command.** `-h`, `--help` and `help` print the
  usage and do nothing else, after any subcommand; the one matcher is
  `internal/clihelp` (`NoArgs` for a no-argument command, `Parse` for a
  flags-only flag set, `Sub`/`Any` under a dispatcher). Never write another
  `case "help", "-h"` list as the only guard: `cfm reset --help` emptied the
  table, `cfm flush --help` freed every TTL ban and `cfm kernsec apply help`
  applied (the flag package stops at a positional). A new command gets a row
  in its package's `cli_help_args_test.go` / `help_args_test.go`, whose fakes
  fail on any backend or API call.
- **Lua validation gate before reloading the edge proxy.** Any change to
  `configs/lua/*` must pass `luac -p` and a LuaJIT `require` smoke-test of all
  modules. Follow `docs/challenge-waf-release-checklist.md` to the letter —
  shipping a Lua file that fails to load takes the WAF/challenge layer down.
- **Generated Lua token files have enforced ownership/mode** (`root:cfm`,
  `0640`). Don't loosen this; post-deploy checks assert it.
- **Scoped vs admin auth is a hard security boundary** (cPanel users get
  scoped viewer tokens, never admin tokens). Validators live centrally;
  out-of-scope access must fail-closed (403). See §6.
- **Code is the source of truth — keep doc-comments and docs in sync.** Stale
  scope docs/comments misled a scope audit more than once. When you change an
  endpoint's auth/scope (or any behaviour a comment/doc describes), update the
  handler doc-comment **and** `docs/endpoint_scope_inventory.md` **in the same
  change**, delete "for now / TODO" guard comments once the work lands, and
  never keep a second copy of a list/matcher that can drift. When a comment
  and the code disagree, trust the code and fix the comment.
- **Edge-engine facts live in ONE table: `edgeengine.Profiles`**
  (`internal/edgeengine/profiles.go`): unit, binaries, commands, conf/log
  dirs, the config-path marker (`PathMarker`, which attributes a listener
  config path to an engine and may be wider than `ConfDir`), the
  legacy Lua token dir, config hooks and process aliases. Before
  it, a dozen packages each carried their own literal engine list
  and paths. A caller derives what it needs: `Names()`, `Lookup`/`IsEdge`,
  `Units()`, `LuaTokenCandidates()`, `ConfFileCandidates`,
  `LogFileCandidates`. Never write a new literal edge list. Adding an engine
  means one Profile plus its place in `fileOrder`. `Profiles` is the
  detection order; `fileOrder` is the precedence of
  first-readable-file lists. Since 2026-12-13 cfm-edge is the only Profile;
  its `LegacyLuaDir` is empty (it never had one). A test that needs a second
  engine appends a fake Profile and restores `Profiles` in `t.Cleanup`.
  Code that counted engines must
  count with `> 1`, not `== 2` (with `== 2`, three active edges fell through
  the dnat resolver's ambiguity check). Both orders are pinned, by
  `profiles_test.go` and by a parity test next to each converted caller.
  `Lookup`/`IsEdge` are exact on the canonical name, like the checks they
  replaced, so a caller that needs leniency normalises first. Still
  engine-specific on purpose:
  - the process-title parsing in `healthmodel`;
  - the `debug_capture` master heuristics;
  - `status`'s per-engine output fields.

  Two security allowlists are decided per engine, never derived (their
  OpenResty paths went with OpenResty):
  - agent file sync's `syncAllowedPrefixes`;
  - the bridge's `nginxUploadAllowedDirs`.

  A new engine must decide each of them explicitly. cfm-edge: neither (the
  decision is recorded next to each list).
- **A new log file needs a rotation entry in the same change.**
  `check_logrotate_coverage.sh` fails CI if a path CFM writes (edge
  `access_log`/`error_log`, a `*_LOG_FILE` key in `cfm.conf`, a
  `/var/log/cfm/…` literal in Go) is neither matched by `configs/logrotate-cfm`
  nor in a directory documented as vendor-rotated. Never list a path a
  distro/panel logrotate config already globs (`/var/log/{angie,nginx,apache2,
  httpd}/`, `/usr/local/apache/logs/`) or the cfm-edge package rotates
  (`/var/log/cfm-edge/`; CFM's hourly pass runs its config too): a second
  declaration is a `duplicate log entry` error that aborts the run. Prefer the existing directory glob over
  a filename (enumerated lists drifted). `--host` checks a live server; details in
  `docs/log-rotation.md`. Every `logrotate-cfm` block sets `dateext` +
  `dateformat -%Y%m%d-%H%M%S` itself, never globally (the hourly pass runs it
  without `/etc/logrotate.conf`, alongside cfm-edge's file in one invocation);
  the same check pins it.
- **Lua has exactly ONE delivery path: `/var/lib/cfm/lua/`, owned by the
  package.** The Makefile stages `configs/lua/` there with `rsync --delete`
  (that flag, not a PKGROOT wipe, is what drops a retired module —
  `stage-pkgroot`, which the rpm path uses, never wipes), the rpm `%install`
  copies `/var` from that staged tree, and `%files` owns each file, so an
  upgrade installs, refreshes and REMOVES modules. Never add a second copy or a
  second copier: an unfiltered copy into `/usr/share/cfm/configs/` plus a
  postinst loop once overwrote the freshly installed modules.
  `check_package_lua_delivery.sh` pins it. A hand-edit under
  `/var/lib/cfm/lua/` is overwritten on upgrade with no backup; the operator
  edit surface is `/etc/cfm/*`.
- **The .deb ships NO dpkg conffile.** dpkg stops an upgrade to ask about a
  conffile both sides changed, `apt -y` cannot answer it, and
  unattended-upgrades skips the whole package; CFM edits several `/etc/cfm`
  files itself (`cfm allow`/`block`, the WebUI editors, `cfm edge ipv6`,
  `cfm kernsec`), so it hit every Debian node. The `/etc/cfm` files are listed
  once, in `packaging/etc-cfm-files.list`, and postinst seeds them from
  `/usr/share/cfm/configs/` the way the rpm's `%config(noreplace)` does: an
  edited file is kept and the new default lands as `<name>.dpkg-dist`; one
  untouched since postinst installed it (its sha256 in
  `/var/lib/cfm/etc-cfm-files.sha256`) is replaced. A new `/etc/cfm` file goes
  into that list AND the spec's `%config(noreplace)`;
  `check_deb_config_seed.sh` pins both, and that the deb target writes nothing
  under `/etc/cfm`.
- **Never write a bare `%macro` in an rpm spec COMMENT — escape it `%%`.** On
  EL, `/usr/lib/rpm/redhat/macros` makes rpm expand macros inside comments, so
  a comment mentioning `%install` injects a real section header (`error: line
  NNN: second %install`; it broke `make release`). It is **EL-only**: Debian/
  Ubuntu rpm parses the same spec happily, so an rpm parse in CI would not
  cover it. `check_rpm_spec_macros.sh` enforces the escape statically, from
  `make rpm` as well as CI. Verify a packaging change for real in an EL
  container: `docs/packaging.md` (parse-only and full-build recipes).
- **Never hand-date the top rpm `%changelog` entry.** EL10 rpmbuild takes
  `SOURCE_DATE_EPOCH` from the newest `%changelog` date and clamps every
  packaged file's mtime to it (a hand-dated top entry made files read "May 4"
  for months). The top entry is `%{cfm_changelog_date}`, and `make rpm` exports
  `SOURCE_DATE_EPOCH` = build time (unless set). Add hand-written entries BELOW
  the auto one, never above: out of order, EL9/EL10 silently drop the rest of
  the changelog (EL8 fails). `check_rpm_spec_macros.sh` enforces the top entry.
  To verify for real, run `make -o build rpm` inside almalinux:10 (build
  `bin/cfm` on the host first); the bare-rpmbuild recipe in `docs/packaging.md` bypasses the
  Makefile and still clamps today's files to 00:00 UTC.
- **A guardrail that cannot run its matcher must FAIL, never report OK.**
  `check_cli_transport.sh` once piped `rg … || true` on a runner without
  ripgrep and passed while checking nothing. CI installs ripgrep next to
  luajit, and every rg-using script hard-fails when `rg` is absent. For any new
  guardrail: `|| true` may swallow "no matches", never "no tool".
- **Tests never touch CFM's live system paths.** Production defaults used to
  be literals, so the suite, run as root anywhere, wrote the LIVE files
  (manual challenges, WAF excludes, notifier history and `notify.conf`, a
  kernsec rollback snapshot of test boot args); CI, not root, never saw it.
  Each such default is now a var the tests point at a temp dir:
  - `webdetector` `defaultStateDir`/`defaultLogDir` (via `TestMain`, and
    `SetDefaultDirsForTest` from the `TestMain` of another package whose tests
    build an Engine, as apiserver does);
  - the `kernsec` rollback snapshot paths;
  - the `sslcollector` `defaultCacheDir`;
  - the `edgegeo` `Path` (`/var/lib/cfm/edge-geo.bin` and its status file, set
    per test; `Run` is started only by the daemon);
  - the `notify` and `detectorscfg` `systemConfigPath` (via
    `SetSystemConfigPathForTest` from the apiserver `TestMain`; the
    detectors-config code otherwise prefers the live `/etc/cfm/detectors.conf`);
  - the `dnat` state paths (`servedCertsWrongPath` and the panel's saved mode
    and priority, set by its `TestMain`);
  - the `edgeban` `DefaultPath` (`/var/lib/cfm/edgeban.json`, `SetPathForTest`);
  - the `ttlban` `DefaultPath` (`/var/lib/cfm/ttlbans.json`, `SetPathForTest`);
  - the `hostsecrets` `Dir` (`/var/lib/cfm/secrets`; `SetDirForTest`, which
    also clears the per-process token caches, from a `TestMain` or per test
    before resolving a token);
  - the `webdetector` `ChallengeGroupsPath` (`/var/lib/cfm/challenge_groups.json`,
    set by the webdetector `TestMain`; saved only by the daemon);
  - the `webdetector` `FormAbusePath` (`/var/lib/cfm/form_abuse.json`, the
    same way);
  - the `webdetector` `VhostArmsPath` (`/var/lib/cfm/vhost_arms.json`, the
    same way);
  - the `webdetector` `VhostVolumePath` (`/var/lib/cfm/vhost_volume.json.gz`,
    the same way);
  - the `webdetector` `AsnRepPath` (`/var/lib/cfm/asn_rep.json`, the same
    way);
  - the `webdetector` `ChallengeFlowPath` (`/var/lib/cfm/challenge_flow.json`,
    the same way);
  - the `webdetector` `CrowdFilesPath` (`/var/lib/cfm/crowd_files.json`, the
    same way);
  - the `webdetector` `ClientRepeatPath` (`/var/lib/cfm/client_repeat.bin`, the
    same way);
  - the `webdetector` `SiteCacheHistoryPath` and `SiteCacheGainPath`
    (`/var/lib/cfm/site_cache_history.json.gz`, `site_cache_gain.json.gz`, the
    same way);
  - the edge tables (`/var/lib/cfm/edge-tables.bin`, `internal/edgetables`):
    written by a serving bridge under `defaultStateDir`, so `SetDefaultDirsForTest`
    moves it.
  - the `takeover` `HistoryPath` (`/var/lib/cfm/account_takeover.json`, set by
    its own and the detectors `TestMain`: the section is built in, so a
    manager test runs it).

  A new default path goes through the same kind of var
  (`TestFillDefaultsPathsFollowTheRedirectableDirs` fails a webdetector store
  added as a literal; the detectors' init-time states create no
  `detectors.state.d`). `check_test_isolation.sh` (`arm` before `go test`,
  `verify` after) is the net: any change to content, mode or ownership of
  CFM's four dirs, which CI creates writable and seeds like a packaged node
  (`ci_seed_cfm_dirs.sh`). Blind spots: paths outside those dirs
  (`/etc/default/grub`, `/etc/sysctl.d`), and root-only tests (lsm enable, nft
  integration) never run in CI. Never "fix" an unwritable watched dir by
  re-owning it (that hands a node's live state to that account). To find a
  writer, run the suite in a mount namespace with an overlay on `/etc`, `/var`
  and `/run` and a tmpfs over the CFM dirs (seeded), then look at what landed.
- **Match surrounding style.** Go packages are small and single-purpose;
  keep new code in the right package rather than widening `main.go`.
- **A per-client key is `ipkey.Client` (Go) / `cfm_tables.client` (the edge's Lua; cfm-edge answers):** an
  IPv6 client is its /64 (`docs/edge-ipv6.md` "IPv6 /64 grouping"). Never key
  an allow, an exact match, a clearance cookie or a log line on it, and never
  add another private "IPv4 or /64" helper: both twins run
  `scripts/tests/fixtures/ipkey.txt`. A counter or rate limit keys on
  `firewall.CountKey` (`core.ClientKey` in a detector, `cfm_tables.count_key`
  at the edge, which knows only the self and IGNORE guards): the /64 only
  where a ban could take it (a guarded /64 counts per address, as its ban does). Its
  alert carries a real address (`Extra["ip"]`), which the sink's checks read
  and `firewall.ExtendClientBlock` widens itself; the kernel nft meters stay
  per address (spoofable sources).
- **What a page polls must be cheap, and is asked through one timer.** Auto-refresh is
  `shared/auto-refresh.js` (`autoRefresh`: paused while the tab is hidden, never two at
  once); `auto-refresh.test.js` fails on a page with a `setInterval` of its own. A card
  that shows a count asks for a count: one Dashboard tab once cost a third of a core for
  two numbers. An answer over the history that many pages ask for is shared for seconds
  (`sharedAnswers`), and its key MUST hold the caller's vhost scope (`answerKey`). A
  scoped caller's read is narrowed before the work, not after. Before and after:
  `BenchmarkWAFEngineSummary`, `BenchmarkPolledEndpoints`.
- **`HistoryStore` reads never take `mu`:** they use `read()` (`scan()` for a walk over a
  whole window), on read-only connections; a deletion uses `maintain()`. Never nest reads.
- **A successful login is reported once, by the reader that already parses its
  log** (`internal/logins.Report`: `ssh_auth`, `ftpd`, `mailtraffic`, and the
  webdetector for WordPress); a
  detector that needs logins takes them from there and never tails a second
  copy. Where a login came from is `internal/logingeo`, not another lookup.
- **`detectors.conf` readers tolerate an inline `;`/`#` comment — don't
  regress it.** `kvInt`/`kvBool`/`kvDur` (`internal/detectors/registry.go`)
  strip it via `cleanScalar`; before that, `KEY = 5 ; note` failed to parse and
  **silently fell back to the built-in default** fleet-wide. `cleanScalar` cuts
  at the first `;`/`#` and is NOT quote-aware. The string readers
  (`kvStrClean` → `detconf.CleanValue`, quote-aware) rely on the parser reading
  a quoted value followed only by a comment as the text between the quotes
  (`detconf.unquoteValue`); without it `BLOCK = "15m" ; note` read as block
  mode `no`. Prefer comments on their own line; scalars must never
  legitimately contain `;`/`#`.
- **A detectors.conf key's type is `detconf.KeyTypes`, never its name.** The
  table is generated from the typed readers (`kvInt`/`kvDur`/`kvBool`/`kvFlt`;
  `go test ./internal/detectors -run TestKeyTypesMatchTheReaders
  -update-keytypes` after adding or retyping one, the same test fails until
  then). The save-time check (`validateDetectorDraft`) and the cfm-admin page
  (catalog `key_types`) both read it; both once guessed from the name
  ("contains WINDOW = duration") and refused `KILL_PER_DB_PER_WINDOW = 8`.
  A key with no typed reader is never refused on format, and the page's value
  check mirrors Go's (`scripts/tests/fixtures/detector_typed_values.txt`).
  A 0 passes only for a duration whose reader's own default is a literal 0
  (`duration0`, 0 = off); a negative int or duration never does
  (`SAMPLE_LIMIT = -1` is a negative slice capacity in exim_queues).

---

## 6. Where we historically lost the ball (read before touching these)

The areas that generated the most rework and "fix-the-fix" churn. Each rule
here is the short form; the subsystem doc it names holds the incidents,
measurements and as-built detail. Move carefully.

### cPanel / panel-auth integration — the single most painful area
The iframe + token transport flow is subtle and easy to regress. Before
changing it, read `docs/cpanel-plugin-token-transport.md` and
`docs/scoped-postdeploy-verification.md`. Specifically:
- Token delivery is **postMessage-first** (with `cfmTokenAck`); URL-token
  fallback is deliberately *not* used when ACK times out.
- `cfmExpectedOrigin` is injected into the iframe URL and is the
  highest-priority expected `postMessage` origin — always validate origin
  AND source.
- Avoid assertion **nonce reuse**; watch for `token_replay`.
- `panelauth` mints scoped viewer tokens; the plugin must not use admin
  tokens.
- A **reseller's** token (WHM > Plugins) covers other people's accounts:
  it takes a WHM session (`app=whostmgrd`), and its accounts come from cPanel's
  files through the signed `scope` claim, never from the request. It is given
  only at the server's own host name: `/cfm-admin/` answers on every host, and
  on a customer's domain the page would share that customer's origin.
- **On the panel ports nobody is kept out of cPanel because of CFM** (operator, 2027-01-01; what that covers: `docs/panel-dnat.md`): without the
  daemon a browser goes to cPanel's login, not to the challenge; inside a session (`/cpsess<digits>/…`) no WAF rule runs.
  Nothing of that goes to the web's ports.
- cPanel **account transfers** (DNAT/rsync `/acctxfer*`, WHM live-transfer)
  need challenge/WAF bypass and generous timeouts (several hang incidents).
- **cPanel's own API/SSO/transfer endpoints** pass unasked on the panel listeners
  (2083/2087/2096) by cfm-edge's list (`modules/cfm_flow/src/panel.rs`, `OWN*`;
  a path is added there, with a test of its own); the
  443 proxy subdomains (`cpanel.`/`whm.`/`webmail.`, `cfm.lua` Step 0d) pass
  only its `/cpsess<N>/` subset (`cfm_panel_hosts.is_session_api`, `SESSION_KINDS`:
  change that in both). Step 0d trusts the Host prefix only behind three gates —
  `proxysubdomains=1` + `proxysubdomainsoverride=0`
  (`proxy_hosts_reach_panel`) and a registrable-domain host (`cpanel.com.gr`
  is a tenant's own domain). Never drop them: without them a spoofed
  `Host: cpanel.x` bypasses the WAF into a docroot. The Go decision engine
  mirrors all three (`panel_session_api.go`); both sides run
  `scripts/tests/fixtures/panel_session_api.txt`. Detail: `docs/waf.md` FP
  case 11.

### WAF false positives — never "done"
**A rule's mode, its tags' modes and its held ban stand once, in
`configs/cfm-waf.rules`** (since 2026-12-28; `docs/waf.md` "Promoting a rule"): change them
there and run `make waf-modes`. **The WAF is cfm-edge's engine**: what a rule matches (since 2026-12-29;
`edge-native/0008-waf-request-rules` and `0010` to `0014`) stands in that file alone, its cases by hand in cfm-edge's
`modules/cfm_waf/tests`; and what the hits of a request make together (since 2026-12-30, `edge-native/0021-waf-verdict`: the order,
the headline, held bans, excludes, the logins' counts, what a cleared client gets) is cfm-edge's judge, `modules/cfm_waf/src/judge.rs`
(its `NATIVE-WAF-DECIDE.md`), by the rule's `cfm` there (`pos`, `say`). Never put a piece of either back into Lua: `cfm_waf.lua` asks
once (`cfm_waf_native_request.lua`), logs and pushes. A new rule is an entry in the file, one in the Go registry, and its tests; the
Lua tests here take `waf_engine_stub.lua` for the engine, which is a stand-in and no judge. Without the engine there is no WAF
(`edge_health` `waf-native-rules` is critical); for an uploaded file without `cfm_body on`, few rules run.

The WAF needs continuous tuning against real apps (Joomla K2 / elFinder
`cmd=<verb>`, `/.well-known/` DCV, WP migration-plugin imports tripping 402).
For an import that trips 402 the remedy is an operator-side temporary
rule-scoped exclude, NOT a code carve-out: an `action`-keyed exemption was
tried and reverted, because no edge-time keying on admin-ajax's `action` is
safe (`docs/waf.md` FP case 6). When adding/strengthening a rule, check it
doesn't trip legitimate panel/app traffic, and promote `logonly` →
`challenge` → `block`, never straight to block. The exception is a CVE under
active exploitation: a detector keyed on the exploit's own marker may ship at
`block` (403) or `challenge`; a leg keyed on a shape or a size instead ships
with its nft ban held per rule (`HoldAutoblock`), and the ban is decided
apart from the 403 (`docs/waf.md` playbook "Exception"). Reference: `docs/waf.md`
(FP case studies, excludes, the promotion playbook),
`docs/challenge-waf-release-checklist.md`.

**What one node sets for its WAF is `[waf]` in `detectors.conf`** (`webdetector/waf_settings.go`; `docs/waf.md` "A node's own settings"), handed to cfm-edge in
`edge-node.policy`. The defaults stand in cfm-edge alone; `configs/lua/cfm_waf.lua`'s `CFG` is only what the Lua goes by where the edge does not say. A new setting: cfm-edge's
`cfm_flow/src/settings.rs` or `cfm_waf/src/judge.rs`, `wafSetting` here, and a line in `scripts/tests/fixtures/waf_settings.txt`, which both repositories hold.

**`docs/waf-rules-ledger.md` is the memory of the rules**: one row per rule
with its age, tier, fleet hits, false positives, what was tried, and a verdict
(`promote` / `fix` / `delete` / `review` / `wait` / `measure` / `keep`). Read a
rule's row before you touch it, and update it in the same change when you add,
promote, demote, narrow, fix or delete one (`TestWAFRulesLedger` fails on a
missing row, a stale tier or an unlisted verdict). The verdicts are
proposals: the operator decides every promotion and deletion. When a
fix did not hold, write that down and propose deletion before another
exemption. A review of the rules on fleet evidence is `/waf-review`
(`.claude/commands/waf-review.md`; its reader: `scripts/waf_rule_ledger.py`).

**A site owner's WAF switch keeps `WAF_CVE` / `WAF_WEBSHELL` on.** A scoped
(cPanel) token's whole-WAF exclude is stored `keep_critical`; at the edge it is
`critical_only` (the WAF runs, cfm-edge's judge keeps those families), never
`skip_all`. Its rule excludes are one rule, never of those families, with an
expiry (`docs/waf.md` "What a site owner may write"). What the operator sets a rule to do on one site (an entry's
`mode`, `waf_site_mode.go`) stays that site's: it leaves no decision on the address, bans
nobody and counts for no 403 detector (`siteModeOwn`); a new consumer of WAF hits checks it too. The family list has
three copies: Go's and the page model's, pinned by
`TestWAFTenantKeptFamilies_Parity`, and `KEPT_FAMILIES` in cfm-edge's `judge.rs`, whose tests read Go's.

### Challenge excludes & scoping
- Exclude/bypass matching must be scope-aware for scoped users; excludes are
  increasingly **file-presence based** rather than config flags. Pre-auth
  login challenge behaviour differs between DNAT and in-path edge modes — verify
  both.
- **A path-based challenge exemption needs both sides.** `/.well-known/` has
  the in-path serving carve-out (`cfm.lua` Step 0a1) AND the decision engine's
  scoring exclusion (`isWellKnownChallengeExempt` in `engine.go`); without the
  second a CA's ACME/DCV validator gets flagged as a scanner (it once broke SSL
  issuance). Both sides run `scripts/tests/fixtures/wellknown_exempt.txt`.
- **A client exemption has mirrors; change them together.** The challenge page
  itself is reached directly (`/__cfm_challenge?next=…`, a location that
  bypasses cfm.lua), so `challengePageExempt` mirrors the three
  `handleDecision` blocks (verified good-bot downgrade, Challenge
  Access-Control entry, exclude-file serve-time match) and sends those clients
  to `next` — except a `next` carrying a `cfm_rt` (that challenged POST would
  be lost) and a `next` a traffic rule would challenge again
  (`ruleHoldsNext`: no exemption lifts a rule). The vhost uniqIP count is a third mirror
  (`vhostChallengeExemptClient`, `uniqip_exempt.go`). That count also leaves
  out a client an armed country / ASN / ip policy holds (`policyHoldsClient`),
  which is no exemption: the client is still challenged or refused.
- **A vhost in LOCKDOWN withdraws every client exemption**
  (`vhost_lockdown.go`, `docs/vhost-lockdown.md`): Step 0 stops bypassing
  crawler (`1`) prefixes for that host (CDN `2` prefixes keep it; a held
  crawler also skips the inline WAF, or bait would get Googlebot nft-banned),
  and the decision and challenge-page mirrors stand down. A new client
  exemption must check `vhostLockedDown` too. The uniqIP count is deliberately
  NOT locked down (it would arm an automatic v2 that outlives the lockdown).
- **Never serve challenge CONTENT at a content URL:** a CDN that ignores the
  origin's `Cache-Control` caches it despite `no-store` (it once served a
  cached challenge with another visitor's token). The page lives only at
  `/__cfm_challenge`; a cleared client bounced back gets one `cfm_nc`
  cache-busting retry, and `edge_health` Check F names the host
  (`docs/edge-health.md`). The edge strips `cfm_nc` before the origin
  (`strip_cdn_bust_arg`, or a signed URL fails), but only on a plain path —
  rebuilding a changed query would send the origin the DECODED path.

### Traffic rules — `Simulate` IS the enforcement path
`trafficRuleStore.Simulate` is wired as the nginx bridge's `RuleDecision`, so
whatever it returns is what the edge enforces; the `/rules/simulate` API just
exposes the same call (it once ignored `Enabled`, so every "start disabled"
preset was live; `disabled_match` carries the would-be match). A rule `allow`
only ends rule evaluation — it never bypasses WAF / vhost challenge / IP
block (OR'd in `cfm.lua` Step 3) — and clearance-cookie holders return at
Step 2b before rules run. A request only a rule blocks is logged
`up=cfm_block_rule` and skipped by the 403 counters (`isRuleBlock403`): a
rule's block never escalates into a 403_flood nft ban. Rule semantics live in
`rules-model.js` on the UI side; change it in the same PR as
`traffic_rules.go`. Docs: `docs/traffic-rules.md`,
`docs/traffic-rules-ux-proposal.md`.

### cfm-lsm — signal, then noise
New LSM rules ship noisy (the first burst needed extensive CRED/OBS/FS
false-positive silencing) — budget for a tuning pass and honour prior LSM
decisions. BPF bytecode can go stale: `make build` runs `verify-bpf-bindings`
and `make release` regenerates objects; don't bypass these. After a BPF or
drain change reaches a node, `cfm lsm selftest` proves each policy still
fires (harmless triggers as `nobody`, never mailed); a new policy gets a
selftest row in the same change (`TestSelftestCoversEveryPolicy`), and a
selftest PASS is the D3a evidence before enforce or retirement.

**Never release the pinned LSM links all at once, and never on the main
loop.** On EL9/EL10 each link's release waits for an RCU-tasks grace period
under ftrace's lock, one after another. A grace period takes 10–60 s under
load, so the old all-at-once refresh blocked the daemon and the kworkers for
minutes. It logged hung tasks on qualityweb, and on 2026-12-20 it rebooted
titan (`kernel.hung_task_panic = 1`). The rules:
- a teardown goes through `PacedUnpinAll` (one release at a time, it pauses
  on a slow release);
- activation runs in its own goroutine;
- an upgrade whose BPF digest is unchanged adopts the pins;
- bump `bpfLoaderGeneration` when the load-time logic changes the pinned
  state.

Detail: `docs/cfm-lsm.md` "Upgrades". Reference: `docs/cfm-lsm.md`,
`docs/kernsec.md`.

### WAF → autoblock (`waf_security`) — move carefully
Turns in-path WAF hits into a persistent nft block via the detector framework
(`internal/detectors/wafsec/` + `waf_security_register.go`, published from
`webdetector.RecordWAFTrigger` via `SubscribeWAFHitEvents`). Design, the
family/rule arming table and the decision records:
`docs/waf-autoblock-design.md`.
- **Phase 1 feeds edge-`block` hits ONLY** (the subscribe callback drops any
  hit whose action != `block`). Never key autoblock on reason family alone: a
  family spans tiers (`WAF_RCE`, `WAF_BACKDOOR` mix block with challenge_v2 /
  logonly rules), so family-only keying bans lower-tier recon. Which families
  can fire is the Go registry (`WAFRule.Blocks`, from `configs/cfm-waf.rules`),
  never a hand-kept list; the rendered `[waf_security]` template derives from
  it.
- **Adding a block-tier rule to a family SILENTLY arms its autoblock**: the
  default is `1 iff WAFFamilyHasBlockRule(fam)`, and existing
  `/etc/cfm/detectors.conf` files inherit it on upgrade. When you promote a
  rule to `block`, decide the autoblock intent in the SAME change: arm, hold
  the rule (`"hold": true` in `configs/cfm-waf.rules`, the default for its `RULE_<id>`
  key, so it reaches configs that predate the rule), or hold the family
  (`heldAutoblockFamilies`). Arming a newly block-promoted family is a
  deliberate opt-in after its own burn-in. Block tier is also what the
  panel-port gate (cfm-edge's `cfm_flow panel`) enforces, so a block promotion arms the
  rule on `:2083/:2087/:2096` too — check the `waf_rule_detail` panel section
  for that rule in the same review.
- **A held block family or rule shadows armed ones** (the first block hit owns
  the headline and ends the list, and `cfm.lua` pushes
  only the headline), so held rules and the held `WAF_TRAVERSAL` family have a `pos`
  of 5000 or more in `configs/cfm-waf.rules`, after every armed block family, as has
  rule 201's block. Keep them there, or arm them (cfm-edge's tests fail on a ban behind a held block). **`WAF_TRAVERSAL` is held
  at `0`** in code (`heldAutoblockFamilies`, the one source
  `wafSecurityFamilies` reads), the reference `detectors.conf` and the coverage
  test; arming it is the operator's `TRAVERSAL = 1`. "Push every
  block-tier hit" was rejected (it removes the cheap-rules-first short
  circuit); revisit only if a second held FAMILY appears, and then by letting
  the judge go on past a held family's block only (decision record in the
  design doc).
- **The Lua edge de-dups pushes per `(ip, reason family, action tier)`**
  within `push_cooldown` (`cfm_waf.lua should_push`), and per RULE for the
  `block` tier (a held rule's push must not swallow an armed one's). An
  accumulate threshold counts cooldown windows, not raw hits — retune when
  Phase 2 turns on challenge-tier families.
- **An nft ban never stops a client behind a trusted proxy** (Cloudflare): on
  the wire it is the proxy's address. The web-related bans (the waf_security /
  webdetector / challenge_* / modsec / cfm_endpoints / cpanel /
  login_bruteforce sections, the challenge server, manual API/CLI bans) also
  go to the edge ban store (`internal/edgeban`), answered `ip_action=block`
  for PROXIED requests only. It is NOT an nft mirror, and every nft allow set
  wins. **A new web blocker or unblock / allow path must call `edgeban.Ban` /
  `edgeban.Unban`.** An automatic blocker bans through
  `firewall.ExtendClientBlock` / `BlockClientPermanent` (an IPv6 client is its
  /64, in its own set `block_v6_clients`; the kernel L3/L4 autoblock stays per
  address, its source can be spoofed) and hands the element they return to
  `edgeban.BanElem`; an unblock also calls `firewall.RemoveClientNet` and
  `ttlban.ForgetClient`. The edge checks its copy (`cfm_edgeban.lua`, from the file of `edge_tables.go`) at cfm.lua
  Step 0e, before every exemption but the static IP/CIDR bypass: **a new
  exemption step goes AFTER it**, or a banned proxied client walks through.
  `[webdetector] EDGE_BAN_MODE` = `enforce` (default) | `log`; kill switch
  `EDGE_BAN`. The rest of nft's IP filter (fleet feeds, `block_v4`, every
  allow) reaches a proxied client through `internal/proxyipfilter` (daemon
  memory, never Lua), after the edge ban store, allows first;
  `PROXIED_IPFILTER_FEED` / `_LOCAL` = `log` | `enforce` | `off` (defaults:
  both `enforce` since 2026-11-26)
  (`docs/proxied-ipfilter.md`).
- **Never a static `listen [::]` in the reference edge confs.** On a host
  without an IPv6 stack it fails the config test and the edge does not
  start. The IPv6 listens live only in the generated
  `cfm-listen-v6-{http,https}.conf`, included through a glob (absent = IPv4
  only), written by `cfm-edge-listen-v6.sh render` (it reloads and confirms;
  under the default an edge start keeps or removes them, never writes them)
  (`docs/edge-ipv6.md`; `check_edge_listen_v6.sh` pins the includes). An
  IPv6 origin hop binds `::1`, so the origin must trust `::1` too: without it
  every IPv6 visitor is localhost to the origin, which is why the script asks
  `cfm realip` (which requires ::1 as soon as the host can do IPv6) before it
  writes the files. On by default (`V6_DEFAULT=auto` in the script =
  `edgeIPv6Default = true` in Go, pinned equal) since the per-IP defences
  group IPv6 by /64; `EDGE_LISTEN_V6 = off` is the per-node kill switch. A
  new per-client control must group by /64 too (§5 "A per-client key"):
  keyed on the full address, a direct IPv6 client rotating in its /64 evades
  it.
- **A connection is NAT'd once, by the first nat chain that rewrites it.**
  Imunify360 DNATs its sets (Cloudflare's ranges among them) to WebShield at
  -100, ahead of CFM's -99 default web redirect, so Cloudflare visitors
  skipped the edge for months. Imunify nodes run `NFT_DNAT_PRIORITY = -101`;
  `edge_health` check H (`web-dnat-order`) warns. Detail:
  `docs/imunify360-gap-analysis.md` ("WebShield").
- **The detector only emits `core.Alert`.** Blocking, leniency (GR/CY
  temp-ban), API reporting and email are the section sink's job
  (`autoblock_sink.go`) — don't reimplement them. A plain alert blocks per the
  section `BLOCK` policy; `Extra["enforcement"]="dryrun"` logs without
  blocking.
- Ships a **soft TTL block** (`BLOCK = "6h"`, self-healing), not `permanent`;
  `DRY_RUN = 1` gives a watch-first burn-in. Every WAF family is a config knob
  (key = family minus `WAF_`); `TestWAFSecurityFamilyCoverage` asserts the
  whole registry and the armed / held defaults.

### WAF CVE detectors (`WAF_CVE`) — named-vulnerability rules
Per-CVE in-path detectors live in the `10000+` rule-id band and emit
`WAF_CVE:CVE_<year>_<suffix>:PRODUCT:TAG`, which the notifier turns into a
`WAF/CVE-YYYY-NNNN` alert (`cveFromReason`). **Read `WAF_CVE.md` before
adding one** (as-built table, "CVE hunting" recipe, backlog, design
decisions).
- **Never write a CVE signature from memory.** The assistant's knowledge
  cutoff predates most target CVEs — get the exact method/endpoint/marker from
  a public PoC, the vendor patch, NVD references, or operator-supplied
  logs/captures. A param *name* legit traffic also sends is not exact enough.
- **What a CVE rule matches is cfm-edge's native engine's alone** since 2026-12-29: no Lua detector
  (`edge-native/0013-waf-cve-rules`). A new one is a rule in `configs/cfm-waf.rules`, as data where the
  engine's operators say it, or with a check in cfm-edge's `modules/cfm_waf` (Rust), which every node
  has to run first; here it gets its id, its mode, its place and its reason (`cfm`). `WAF_CVE.md` §7 has the steps.
- **`WAF_CVE` is armed by default** (`CVE = 1`): an un-armed family is dropped
  by `wafsec` before the sink, so `CVE = 0` would notify nothing. Hold a
  lower-confidence CVE rule per rule (`RULE_<id> = 0` / `HoldAutoblock`), not
  the family. (`WAF_WEBSHELL` is armed too: exempt a benign `/c99.php` scanner
  with `ALLOW_UA_CONTAINS`/`ALLOW_NETS` or hold `RULE_413 = 0` rather than
  un-arming the family.)
- **Id parity is enforced, and a mode stands once.** A new `10xxx` id needs its entry in `configs/cfm-waf.rules` **and** in
  `internal/webdetector/waf_rule_ids.go` (`TestWAFRuleIDs_AreTheRulesFiles`), plus
  positive+negative cases in cfm-edge's `modules/cfm_waf/tests`. A promotion/demotion edits `mode` / `modes` / `hold` of
  the rule in `configs/cfm-waf.rules`, then `make waf-modes` writes the Lua's and Go's
  copies (`TestWAFModesAreTheRulesFiles`); never edit those. `mode: block` is the `waf_security` arming source.
- Key the rule on the exact endpoint/marker, reuse the engine's hardened checks
  (its upload rules' `php.rs` / `names.rs`, not a raw `<?php` scan), and decide autoblock
  intent in the same change. **A rule keyed on a request FIELD reads it as PHP registers it**:
  `fields.rs` in cfm-edge (`Field`, `Req::each`), never a hand-rolled split: a field the edge reads
  differently from PHP is a bypass. The Lua has no reader since 2026-12-30
  (`edge-native/0017-php-field-reader`). Change the reader only with cfm-edge's `make test-rust` passing, which compares it with a real PHP.

### Concurrency / process lifecycle
- When spawning subprocesses or background refreshers, ensure reaping, bounded
  backoff, and stale-snapshot markers rather than advancing heartbeats on
  failure (early bugs: zombie tailers, panics, snapshot-refresh races). An
  unknown must never read as OK: a failed read is an error, not a clean empty
  result.
- **A failed edge reload is never silent, and never worked around.** The
  package's reload after an upgrade warns loudly on failure (pinned by
  `check_package_lua_delivery.sh`), never HUPs the master instead (that hides
  a unit that cannot reload), and `edge_health` check I
  (`edge-reload-stale`) warns while the workers predate CFM's Lua or the
  unit's last reload failed (rigel, 2026-12-08: securetmp vs `PrivateTmp`,
  8 h of old Lua). In a boot-time script a write that fails (a read-only root
  for seconds after an unclean shutdown) is an unknown: change nothing and
  say so, never turn it into a decision such as "IPv4 only"
  (`cfm-edge-listen-v6.sh` `dir_writable`, `docs/edge-ipv6.md` gotcha 10).
- **mmap'd readers: the lock must cover the READ, not just the pointer
  load.** `internal/enrich` GeoLite2 readers are mmap'd (`Close` munmaps); a
  lookup that dropped `mu.RLock` before reading crashed the daemon (SIGSEGV)
  when a database refresh closed the reader. `readGeo` holds the RLock for the
  whole read; a reader is closed only after it is detached under `mu.Lock`.
  Apply the same rule to any mmap'd or otherwise closeable shared resource.
  Corollary: then never take the WRITE lock on a hot path (even for a
  nanosecond rate-limit check — with Go's writer preference it stalls every
  reader); `statChk` is an atomic for that reason. Test mmdb code with
  `internal/enrich/mmdb_testutil_test.go` (spec-valid `.mmdb` at test time;
  `TestHotSwapNeverReadsAClosedReader`).
- **Both geo schemas must be read everywhere**: MaxMind's and IPLocate's flat
  one land under the GeoLite2 file names, and every reader (`geodb.go`,
  `internal/edgegeo`, which makes cfm-edge's table) must read both (for a long
  time none read IPLocate's and the node silently had no geo). Measure a third-party schema on the REAL file,
  never from its docs (IPLocate's `asn` is a string; a typed-`uint` decode
  failed the whole record).

### Traffic classifier / fingerprint reputation ("evidence ledger") — shadow-first signals, operator-armed enforcement
Read **`docs/abuse-defense-progress.md`** first (where we are, the dated
measurements), then the plan of record and decision log for each side:
**`docs/challenge.md`** for the challenge itself (doctrine, the page, PoW, the
score, grains, confirm and ask, clearance, every tell and log key) and
**`docs/challenge-arming.md`** for when a vhost or an IP gets challenged and
when it lifts (the arm ledger, P1–P11).

**The invariant — do not cross it: no SIGNAL keys enforcement on a fingerprint
automatically.** A fingerprint (TLS/JA4) is a **population, not one client**
(a legit browser shares a coarse TLS bucket with a farm). The
`WAFHitEvent` published to `waf_security` carries **no** fingerprint, and WAF
attribution uses the handshake-derived `cfm_tlsfp`, never the spoofable
`X-CFM-TLS` client header. A request relayed by a trusted proxy carries the
PROXY's handshake, so `cfm_tlsfp.value()` returns no fingerprint for it.
Likewise origin is never innocence and datacenter-ASN alone never drives an
adverse decision. The ONE fingerprint enforcement path is the
**operator-armed** per-fingerprint policy: cfm-web `fingerprint_policies` →
agent pull → `fppolicy.go` → the edge tables (`edge_tables.go`, cfm-edge) → `cfm.lua` Step 0c (`deny`
403s pre-clearance; challenge tiers are a floor for uncleared clients); the
panel ports enforce an armed `deny` too (cfm-edge's `cfm_flow panel`,
`PANEL_FP_POLICY_MODE`, default enforce) while challenge-tier fingerprints
stay observe-only there (the panel serves no per-request challenge). The
same feed carries **country / ASN / ip (address or CIDR) policy kinds**,
matched on the per-IP decision path (the strongest covering policy wins).
Since 2026-12-15 they take `deny` too (operator decision: an EMERGENCY lever
from cfm-web, always with an expiry; a deny is a decision-path block that no
per-IP entry, solved-ok state or exemption softens, and a cleared client meets
it at `cfm.lua` Step 2b, only while a client deny is armed. The edge matches a
deny itself first (cfm-edge, from the daemon's file, `cfm_tables.lua`;
`EDGE_CLIENT_DENY`, default `enforce` since 2026-12-25) and in any doubt asks
the daemon, at Step 2b through `/nginx/ippolicy`; it also refuses the panel ports' logins, and its
403s, logged `up=cfm_block_policy`, are skipped by the 403 counters,
`isClientPolicyDeny403`; a bare IPv6 target is its /64), and any `challenge_v2`
policy may carry `confirm` ("Challenge + click": the covered solve must click
the confirm button whatever input it reports, `policyConfirmArm`,
`v2_confirm_arm=`). An older node ignores `confirm` (plain challenge_v2) and
drops an ip kind or a geo deny it does not know.
Knobs `[webdetector] FP_POLICY` (`0` kills all kinds) / `FP_POLICY_ALLOW_FPS`.

**ChallengeV2 — couplings a code change can break:**
- The edge serves `challenge_v2` as the same page as `challenge`; the rung is
  enforced at verify. The wire/ipState stays plain "challenge"; the verbatim
  tier reaches cfm.waf.log/history; challenge-tier hits never feed
  `waf_security`. An OLDER edge maps an unknown WAF mode to `disabled` —
  upgrade before setting the tier (`docs/waf.md`).
- **Arm grains** (the list also lives in `challenge_v2.go`'s header):
  fingerprint policy, geo policy, a vhost challenge (`vhost`: every manual
  arm on a concrete host, and an automatic one whose source
  `CHALLENGE_V2_AUTO_VHOST` arms;
  there is no v1 tier and no per-vhost tier pin since 2026-12-07), `unsolicited` (a web
  solve no challenge covered: withheld, never refused), `all` (checked last:
  any other solve, every scope, `CHALLENGE_V2_ALL`, default on since
  2026-11-25 — "v2 everywhere"), and rung marks from
  three writers — a traffic rule with action `challenge_v2` (per ip+host;
  `rules-model.js` and `traffic_rules.go` change together), a WAF rule at
  `"challenge_v2"` (per IP, recorded in `handleIPPush`), and the malpath
  challenge (`CHALLENGE_PATHS`, per IP, `CHALLENGE_V2_PATHS`). Marks are read
  for web-scope verifies only, and only a web-scope solve releases the IP's
  decision. An unblock clears every rung mark (`clearChallengeV2Marks`).
- **Exemptions at verify are grain-scoped.** The FCrDNS good-bot waiver
  (`CHALLENGE_GOODBOT_EXEMPT`, `v2_waived=`) applies only under a geo / vhost
  arm (the grains the decision exemption softens), the unsolicited and the
  `all` grains, and never in lockdown; fp policy and rule/WAF marks stay
  strict. Only `internal/goodbot`'s crawlers verify (no Baidu, no
  `google-proxy-*` fetchers), so those are rejected under `all` too. The real-input rescue
  (`v2_rescued=input`) applies under every grain but never above its fixed cap
  (`rescueMaxScore`) and never with a certain tell (webdriver / headless UA).
  Making webdriver / headless UA reject at every tier was measured and
  rejected (unarmed, they are mostly site owners' own tools); the `all` grain
  (2026-11-25) rejects a failing solve at every challenge anyway, but only
  one that was challenged, and the input rescue still clears.
- **ONE resolver for "is this vhost v2": `challengeV2VhostTier`**, serving
  the gate and every surface (`v2_via=manual|auto:<source>`). Every manual
  arm is v2 (an arm is an arm); a `rung` an older caller sends to
  `vhost/add` changes nothing (`v1` is answered with a `rung_note`). The way
  out for one vhost is not to challenge it: `challenge remove` (a manual
  arm, which wins over an exclude) or a Challenge exclude (an automatic
  one); node-wide `CHALLENGE_V2_FALLBACK = all` / `CHALLENGE_V2_PASSIVE = 0`
  (`CHALLENGE_V2_ALL = 0` softens neither a manual arm nor an armed source).
- The malpath challenge also revokes the IP's clearance (the edge must not
  honour, nor the challenge page wave through, a revoked cookie), and its
  failed visits hold, then ban — malpath-marked IPs only: other grains'
  rejects are site owners' own bots and arm-held farms. Detail:
  `docs/challenge.md`, the per-IP challenges.
- **A verify outcome is booked only by `bookOutcome`**
  (`challenge_outcome.go`): the ask / reject / solve line and every store,
  stream and hook after it. A new store is a line there, a new outcome path a
  call to it, never a direct call from the verify handler
  (`TestVerifyHandler_BooksOnlyThroughBookOutcome`);
  `TestVerify_OutcomeBooking` pins what each outcome books.
- **A new challenge mechanism is counted in the challenge flow**
  (`challenge_flow.go`, `docs/challenge-arming.md` §5.7): book it there and
  give it a row in `flowMechanisms`, and cfm-web shows it with no change of
  its own. Counts only: nothing decides from it.
- **A reject writes its own `challenge_v2_reject` history row, never
  `challenge_solved`** (`detection_history type=challenge_v2_reject
  node="all"` is the FP-hunting query).
- **Scoped callers never see operator policy**: the whole `v2` / `v2_*`
  payload family (by prefix), `ms`, `src`, `scope` and `sig` are stripped for
  scoped callers (`docs/endpoint_scope_inventory.md`); stripping `v2` alone
  leaked the grain through its siblings. Payload `ptr` is stripped too, as
  defence in depth only (scoped drilldowns already show a per-IP PTR).
- **Report what was reported**: absent keys mean not reported, never a
  fabricated zero; humanity keys are omitted when the scorer did not run.
  Corpus-only readings (`dm`/`dpr`, trajectory, `rf`, `ua_stack`) are scored
  by nothing until the corpus says so; a new tell is written from the corpus,
  never from memory, and a single spoofed device claim never rejects alone.
  The real-input rescue only ever clears. `src=` and `scope=` are log-only,
  never an arm. The confirm fallback (`challenge_v2_fallback.go`) turns a
  would-be reject with no certain tell, from the audience (GR/CY, not a
  datacenter ASN), under a geo / vhost / all grain, into the confirm step's
  Continue button; its click passes (`v2_rescued=confirm`), corpus-only.
  Kill switches: `CHALLENGE_V2_HW_TELLS`, `CHALLENGE_V2_OS_LIE`, `CHALLENGE_V2_FALLBACK`,
  `CHALLENGE_V2_INPUT_RESCUE`, `CHALLENGE_V2_UNSOLICITED`,
  `CHALLENGE_V2_PATHS`, `CHALLENGE_PATHS_REVOKE`,
  `CHALLENGE_V2_PATHS_REJECT_BAN`; the automatic would_ask ask
  (`challenge_confirm_ask.go`): `CHALLENGE_V2_CONFIRM_ASK` (the whole ask)
  and its widenings `CHALLENGE_V2_ASK_KEY`, `_RESOLVE`, `_CLK_SKIP`, `_TZ`,
  `_DEVNETS`, `_GROUP`, `_UA_STACK`, `_NOCTX`, `_NOCTX_WIDE` (each a member or rule; none acts with the ask off). The client-authored humanity report stays
  spoofable by a signal-aware farm (the HONEST LIMITS block of `challenge_v2.go`); a farm
  running real browsers is the operator fingerprint / geo policy's job.

### Site Cache (per-vhost edge caching) — bypass-by-default, the rails are absolute
CFM once shipped a GLOBAL cache and it broke redirects, SSO, webmail and
cPanel — every rule here exists because of that. Design + as-built:
`docs/site-cache-design.md`; operating it: `docs/site-cache-runbook.md`.
- **Bypass-by-default, pinned by `check_site_cache_config.sh`.** The confs
  pre-set `$cfm_cache_skip "1"`; only cfm-edge (`cfm_flow`, static files) and `cfm_cache.lua`
  (`micro_gate`) flip it. Keep the guard strict and mutation-test any change
  to it (its header lists what it pins). nginx `set` / `map` / a regex named
  capture / `set_by_lua*` on a `$http_*` / `$upstream_http_*` / `$cookie_*` /
  `$arg_*` variable SHADOWS the real value (a `map` for the whole http block),
  so a stray `map … $http_authorization` would silently turn the
  credentialed-request rail off — the guard refuses every such writer.
- **Tier B: arming a vhost's micro tier is the opt-in.**
  `MICRO_CACHE_ENFORCE` (default `1`) is a node-wide kill switch like
  `SITE_CACHE`; the per-vhost arm is what guards a tenant. Before arming micro
  on a new kind of app (a shop, a membership site), follow runbook §7. The
  edge reader treats an ABSENT field as off (fail-safe). Micro is entered
  at cfm.lua's Step 4 (after WAF, challenge, bridge decisions), at the Step 2b
  clearance fast path (after the WAF; a cleared client skipped the rest
  anyway) and, for a bypass-list crawler (`1`) only, at the Step 0 bypass,
  which skips those steps anyway; a crawler's entries live in their own
  keyspace (`gc<gen>|…`, `ngx.ctx.cfm_micro_class`), so a page stored for a
  crawler never reaches a visitor. `cfm_micro_entry_structure_test.lua` pins
  all three entries.
- **A trial never stores** (`trial_since`; runbook §7a): cfm-edge answers no to
  every page of it, `trial` where it would be yes, and the daemon counts
  (`site_cache_gain.go`). The candidates' own numbers are an upper bound from the
  log line, which has no cookies: never present them as what a site would get.
- **Tier A's static recipe/TTL are labels.** The static locations follow the
  origin's Cache-Control/Expires with a 1 h fallback; don't document or
  promise a static TTL the edge doesn't apply. A micro TTL is any from 5 s to
  24 h, set on the stored answer by cfm-edge (`cfm_cache_keep`);
  the four zones are tiers by `inactive`, and the guard pins them to
  MICRO_BUCKETS.
- **The rules are cfm-edge's (2026-12-29), and so are the policies at the edge.** Which request may come from a copy,
  what may be stored, for how long, which `Set-Cookie` lines go: its `cfm_cache` crate (`NATIVE-CACHE.md` there), by the file
  `edge_cache.go` writes. `cfm_cache.lua` only asks and acts; never put a rule back into it. A rule changes in cfm-edge with its
  cases in `scripts/tests/fixtures/site_cache_cases.txt`; both repositories hold the same file (cfm-edge's CI compares it with
  this one's main: merge here first). `TestEdgeCacheFixture` writes the policy file's fixture (`-update-edge-parity`; REVIEW the diff,
  a changed key is a behaviour change).
- **A scoped caller turns the page tier on only after a day's trial** (`siteCacheScopedPages`, in the daemon; static is free, an admin
  needs none). The page speaks of Files and Pages, one step for each site; no number leaves it, only its place (Advanced, More, Tools).
- **The cfm-admin page model is a pinned copy.** `site-cache-model.js`
  mirrors the daemon's host / TTL / recipe / cookie rules and the edge's
  reading of a TTL; `site-cache-model.test.js` and
  `scripts/tests/fixtures/site_cache_ui_parity.txt` (run against the daemon's
  set path and `parseCacheTTL`) and `site_cache_cases.txt` tell you when the page
  must follow a rule, recipe or TTL change. The page's saves are merge
  patches carrying only what the operator decided; never make one resend the
  whole form (it silently reverted concurrent changes and switched caching
  off).
- **Every edge counter goes through `cfm_shdict.incr(dict, key, n, ttl)`**,
  never `shdict:incr(key, n, init)`, which loses counters on a crc32 collision
  (lua-nginx-module 0.10.26; per-IP rate counters hit it routinely).
  `cfm_shdict_test.lua` fails a new direct `incr` call with an init argument
  (`d:incr`, `d.incr`, `d["incr"]`, in modules and confs' inline Lua; an alias
  is not seen) and requires the helper to be bound as `local shd`.
- **A shared dict's size change resets it on reload** (a same-size reload
  keeps it); key counters on a fixed-size digest so capacity is a fixed
  number of counters.
- **The never-cache rules differ by tier. Don't document them as one list.**
  Both tiers: Authorization, `Set-Cookie`/private/no-store, non-200, a
  request accepting neither br nor gzip (`$cfm_cache_no_ae`: served, never
  stored, because LiteSpeed answers it uncompressed without `Vary`),
  panel/webmail hosts, GET/HEAD only, script paths, a declared size cap
  (Tier A 10 MB `$cfm_cache_too_big`, Tier B 5 MB `$cfm_micro_too_big`);
  session cookies, credential headers and admin paths are Tier B only. ONE Tier B exception: a
  response whose Set-Cookie headers are ALL tracking cookies is stored, and the
  tracking lines are stripped from every micro response by
  `cfm_cache.micro_setcookie_filter` (`$cfm_sc_unsafe`, fail-closed "1"). That
  filter must stay in the server-level `header_filter_by_lua_block` (a
  location-level one replaces it). A cookie the EDGE adds before the micro
  exec (the Step 2b `cfm_clearance` refresh) is recorded in `$cfm_edge_sc` by
  `cfm.lua` `append_set_cookie`, and the filter leaves exactly those lines
  out of `$cfm_sc_unsafe` (`micro_note` reads that variable): kept on the
  response, never in the stored copy, so each visitor gets their own back
  (design §5.5.1). Any other edge Set-Cookie must go through
  `append_set_cookie` too, or it keeps the response unstorable. A node can run
  new Lua with an old conf: `$cfm_micro_max` says its tiers, and with others no page is
  cached. Cookie list: runbook;
  details: design doc.
- **What the header filter does is compared with cfm-edge** (`$cfm_cache_answers`, a map by host; cfm-edge's
  `modules/ngx_cfm/src/answers.rs`): a change of `micro_setcookie_filter`, `trial_answer` or `observe` goes into both, or `edge_health`
  `native-cache` warns. Nothing but the map writes the variable: cfm-edge puts `done` there, and the Lua stands back at that word.
- **Incident:** `SITE_CACHE = 0`, purge, `SITE_CACHE = 1` (runbook §8); a purge reaches the edge in ~2 s, whatever the switch says.
- **`detectors.conf` edits apply without a reload** (the manager polls it).
  SIGHUP ends the daemon (its only handler saves the TTL bans and the traffic
  mix, then re-raises),
  so `systemctl reload cfm` restarts it (systemd `Restart=always`). A config
  reload builds a new webdetector Engine; it follows any save (a file's mtime, size or inode) and
  the rotation of a tailed detector log (inode).

---

## 7. Key docs (pointers, not duplication)

| Topic | Doc |
|---|---|
| Roadmap (where CFM is going: in-flight + backlog) | `docs/ROADMAP.md` |
| WAF behaviour & tuning | `docs/waf.md` (hub) |
| WAF rules ledger (per rule: age, tier, fleet hits, false positives, fixes tried, promote / fix / delete) | `docs/waf-rules-ledger.md` |
| Challenge/WAF release gate | `docs/challenge-waf-release-checklist.md` |
| cPanel token transport | `docs/cpanel-plugin-token-transport.md` |
| Scoped-mode post-deploy checks | `docs/scoped-postdeploy-verification.md` |
| MFA rollout | `docs/mfa_rollout_regression_checklist.md` |
| BPF LSM | `docs/cfm-lsm.md` · Kernel hardening: `docs/kernsec.md` |
| Detectors (incl. leniency §6) | `docs/DETECTORS.md` |
| Detectors config unification (design: srcresolve / detectors.d overlays / converged defaults) | `docs/detectors-config-unification.md` |
| `what's_wrong` root-cause engine (contract + roadmap) | `docs/whats-wrong-rootcause.md` |
| The challenge (ChallengeV2: doctrine, page, PoW, score, grains, confirm and ask, clearance, tells, signals, log keys) — **PLAN OF RECORD** + decision log | `docs/challenge.md` · central fingerprint store in **cfm-web** (`cfm-web:docs/fingerprint-reputation.md`) |
| Challenge arming (when a vhost or an IP gets challenged, who passes, when it lifts; the arm ledger, P1–P11, P8 = segments instead of the whole vhost, P9 = form endpoints, P10 = ASN reputation) — **PLAN OF RECORD** + decision log | `docs/challenge-arming.md` |
| Challenge abuse samples (form farms, solver farms, automation browsers kept unbanned on purpose to see whether the defences catch them; a ledger, read by no code) | `docs/challenge-abuse.md` |
| Form abuse (registration / contact / newsletter forms filled with a victim's address; the `form_abuse` signal and the path-scoped arm, P9) — **PLAN** | `docs/form-abuse.md` |
| Abuse defense — **progress journal** (start here: current picture, fleet state, weekly reads) | `docs/abuse-defense-progress.md` |
| Under-Attack Mode (design: escalation state + campaign fingerprinter) | `docs/under-attack-mode.md` |
| Edge unification & shared Lua | `docs/edge-unification-plan.md` |
| Scope/host-bound clearance model | `docs/security/challenge-scope-mapping.md` |
| sslcollector (cert discovery + socket API) | `docs/ssl-collector.md` |
| WAF → autoblock (`waf_security`) | `docs/waf-autoblock-design.md` |
| WAF CVE detectors (`WAF_CVE`) | `WAF_CVE.md` (as-built + backlog + design decisions + "CVE hunting" recipe) |
| Admin/WebUI API | `docs/webui-api-curl-recipes.md` (recipes + sample responses) |
| DNAT bypass | `docs/dnat-bypass.md` · Debug capture: `docs/debug-capture-runbook.md` |
| Proxy latency: measuring & origin keepalive | `docs/proxy-performance.md` |
| Endpoint scope inventory | `docs/endpoint_scope_inventory.md` |
| Traffic rules: match fields, semantics, examples, API | `docs/traffic-rules.md` · UX review + open proposals: `docs/traffic-rules-ux-proposal.md` |
| Panel DNAT (cPanel / WHM / DirectAdmin ports through the edge) | `docs/panel-dnat.md` |
| CLI commands no topic doc owns (`webtop`, `bots`, `firewall status/path`, `health`) | `docs/cli.md` |
| MySQL Governor | `docs/mysql-governor.md` |
| Outbound Abuse Sentinel (per-uid outbound SMTP / scan / HTTP abuse) | `docs/outbound-sentinel.md` |
| Packaging: verifying an rpm change in an EL container | `docs/packaging.md` |
| Setting up a node (new server or disaster recovery: order, per-node values, what no package does) | `docs/node-setup.md` |
| Log rotation (who rotates what) | `docs/log-rotation.md` |
| Origin real IP (the origin sees the visitor, not the edge's 127.0.0.1; `cfm edge realip`) | `docs/origin-real-ip.md` |
| Live: what the edge does now (cfm-admin page, `/api/v1/system/edge-stats`, MCP `edge_stats`) | `docs/edge-stats.md` |
| Edge body facts (cfm-edge's `ngx_cfm` reading whole request bodies; `cfm edge body on` / `off`, shadow) | `docs/edge-body-facts.md` |
| Edge IPv6 listen (on by default since IPv6 /64 grouping, `EDGE_LISTEN_V6 = off` the kill switch; generated listen files turned on by `render`, re-checked before every edge start) | `docs/edge-ipv6.md` (operator runbook, why and gotchas at the top) |
| ClamAV upload scanning (scope, inline mode, signature excludes) | `docs/clamav.md` |
| Backup check (JetBackup / Virtualmin / Proxmox → detection_history) | `docs/backup-check.md` |
| Account forensics (one cPanel account's WordPress compromise triage, MCP `account_forensics`; core/plugin files against wordpress.org's checksums, MCP `wp_checksums`; read-only phase of the account IR plan) | `docs/account-forensics.md` |
| Persistence audit (SSH keys in every authorized_keys, every crontab line: inventory + change log, `cfm audit`, record only; cfm-admin Audit; a flagged change is a `persist_*` detection_history event + a PERSIST/CHANGE alert; MCP `persistence_audit`) | `docs/persistence-audit.md` |
| Account takeover (shadow: a cPanel, ssh, FTP or WordPress login from a country that login was never used from, with what it did; one login history fed by `internal/logins`; an `account_takeover` detection_history event + an ACCOUNT/TAKEOVER alert, never a block; replaying a node's logs) | `docs/account-takeover.md` |
| Mail abuse findings (hacked site / contact form, mailbox spike, hijacked mailbox → detection_history) | `docs/mail-abuse.md` |
| Mail deliverability findings (a provider blocking / throttling this server, per forwarder / sender; backscatter in the queue; monitoring only) | `docs/mail-deliverability.md` |
| Alert log (every notifier event + its delivery outcome → `/var/lib/cfm/alerts.db`, `/api/v1/alerts`, cfm-admin Alerts, MCP `alerts`) | `docs/alerts.md` |
| Site Cache (per-vhost edge caching): design + as-built / operating it | `docs/site-cache-design.md` · `docs/site-cache-runbook.md` |
| Vhost lockdown (no client exemption on a manual vhost challenge: crawler storms) | `docs/vhost-lockdown.md` |
| Proxied-client IP filter (fleet feeds, local bans and allows for clients behind Cloudflare) | `docs/proxied-ipfilter.md` |
| The ignore list (`cfm.ignore` + `IGNORE` feeds, once `NOBAN`: never banned or challenged per IP automatically, no port opened; `internal/proxyipfilter`) | `docs/ignore-list.md` |
| IPv6 fragment guard (CVE-2026-139281 mitigation without a reboot: `ip6 cfm_frag6_guard`, `FRAG6_GUARD`) | `docs/frag6-guard.md` |
| ICMP error guard (CVE-2026-157840 "ConfusedTCP" mitigation without a reboot: `ip cfm_icmp_err_guard`, `ICMP_ERR_GUARD`) | `docs/icmp-err-guard.md` |
| Imunify360 vs CFM: what Imunify catches that CFM does not (measured on earth; status of each gap) | `docs/imunify360-gap-analysis.md` (WebShield included) |
| PHP runtime defense (CFM-managed Snuffleupagus; CFM writes no PHP extension of its own) | `docs/roadmaps/php-runtime-defense.md` |

Comments citing "audit Fnn" (Lua, confs, tests) refer to the closed
2026-07 edge-Lua audit, deleted 2026-11-18: `git log --diff-filter=D --
docs/edge-lua-audit-2026-07-08.md` finds the commit; read it at that
commit's parent. Its two open items are in `docs/ROADMAP.md` §1.

**Docs policy.** A doc earns its place by being current or by holding a
decision that would otherwise be reopened. Finished audits, closed plans and
"as-built" notes the code now states are deleted, not archived: git history
keeps them, and a stale doc read as current misleads (code moves on, the doc
does not). The one exception is `edge-native/`, the record of edge Lua moved into
cfm-edge (§1, "Moving edge Lua into cfm-edge"). A standing "no" goes into `docs/ROADMAP.md` as a `[decided]` line.

---

## 8. Releasing & CHANGELOG

**The version IS the date, in UTC.** The Makefile sets
`VERSION ?= $(date -u +%Y.%m.%d)` (every release timestamp is `date -u`, so a
build never lands on a different day by host timezone). The `.deb` and the git
tag carry a `-HHMMSS` UTC suffix (`vYYYY.MM.DD-HHMMSS`); the CHANGELOG heading
is **date-only** (`YYYY.MM.DD`) — the date is the unit of release. There is no
separate semver to bump. The release ritual is:

```bash
make release    # builds bin/cfm, then the .deb and .rpm; also stamps CHANGELOG (below)
make sync       # rsyncs today's .deb/.rpm (+ checksums) to the remote repo
```

- `make release` runs `bypass-list trusted-proxies ai-fetchers bpf deb rpm` (BPF needs `clang` +
  `libbpf-dev`). `bypass-list` re-fetches `configs/challenge_waf_bypass.conf`
  (crawler + CDN ranges) and `trusted-proxies` refreshes
  `configs/trusted_proxies.conf` (Cloudflare's ranges for `CF-Connecting-IP`),
  both fail-safe (`--strict`: a failed, shrunk, out-of-bounds or poisoned feed
  ships the last-good file, never a partial list; rules in
  `scripts/build_bypass_list.py` and the Makefile). The offline validator
  failing, or no Python >= 3.9, stops the release; `BYPASS_REFRESH=0` skips
  both for an offline build.
- Bypass prefixes are `<cidr> 1;` (crawler) or `<cidr> 2;` (a `CDN_SOURCES`
  entry, QUIC.cloud); a vhost lockdown withdraws only the `1` kind, and the
  validator fails a list that lost its `2` lines. **Never add a source whose
  target URL anyone can choose** (ChatGPT-User, Stripe webhooks, uptime
  monitors): a bypass skips the WAF too (`cfm.lua` Step 0), so it becomes a
  free WAF-bypass proxy; such callers need a path-scoped exclude. That
  includes Google's user-triggered fetchers (`google-proxy-*`; the bypass
  takes Google's common and special-case crawler feeds only, and
  `internal/goodbot` never verifies those PTRs): ~440 of them walked a forum
  on orion for days in 2026-11.
  The AI fetchers (ChatGPT-User, Perplexity-User, Claude-User and their
  crawlers) are a challenge EXCLUDE instead, never the bypass:
  `configs/challenge_exclude_ai.txt`, refreshed by `make release`
  (`ai-fetchers`, `scripts/build_ai_fetchers.py`), each rule the bot's
  published ranges AND its UA, `skip_vhost_only`, so the WAF still runs.
  Only a list a vendor publishes FOR the bot: never a vendor's shared egress
  (Anthropic's outbound ranges carry every customer's traffic, Claude Code
  sandboxes included; a chosen UA from there would lift every vhost-wide
  challenge).
  `trusted_proxies.conf` is Cloudflare-only on purpose: a proxy that passes a
  client-supplied `CF-Connecting-IP` through (QUIC.cloud does) must never be
  added.
- `make release` also cuts a **tag-only GitHub release** (that day's
  CHANGELOG section as notes, `scripts/release-notes.sh`) with **no
  `.deb`/`.rpm` attached**; `make sync` is what ships the binaries
  (+ `checksums.txt`) to the apt/yum repo.

- **`make release` must leave the tracked tree clean**, or the next `git pull`
  needs a stash (597 had piled up by 2026-12-22). A build never writes a
  tracked file it does not commit: the rpm version goes in through
  `--define cfm_version` / `cfm_release`, the checksums go to
  `build/checksums.txt`, and `restore-bpf-objs` puts the committed `.o` back.
  `.gitignore` covers `/build/` and the rpm output folders, so a `git add .`
  (`make git`) cannot commit them.

### CHANGELOG discipline (dating is now automated)

1. **While working (the only manual step):** add a bullet under
   `## [Unreleased]`, grouped by **Added / Changed / Fixed / Security /
   Removed**. Keep entries operator-facing (what changed, why it matters) — not
   "fixed typo".
2. **`make release` stamps, commits and pushes it**: `scripts/stamp-changelog.sh
   $(REL_DATE)` moves `[Unreleased]` under a `## YYYY.MM.DD` (UTC) heading and
   leaves a fresh empty `## [Unreleased]`. The commit is path-scoped to
   `CHANGELOG.md`, `configs/challenge_waf_bypass.conf`,
   `configs/trusted_proxies.conf` and `configs/challenge_exclude_ai.txt`
   (`git commit -- <those>`), never the whole
   tree, so built binaries / BPF objects are never swept in. A failed
   commit/push warns but never aborts a good release.

The stamp is idempotent: an empty `[Unreleased]` (only `_Nothing yet._`) is a
no-op, and a second build the same day appends under the existing
`## YYYY.MM.DD` section (one section per day). `make changelog` runs it
standalone (edits only, no commit). The date always comes from the Makefile
(`REL_DATE := date -u +%Y.%m.%d`), so it can never drift from the package/tag
date. The CI `changelog` guard (`scripts/tests/check_changelog_entry.sh`, §3)
keeps `[Unreleased]` stampable and nudges every runtime-code PR to carry an
entry.

## 9. Workflow

- Develop on the feature branch you were assigned; create it from `main` if
  missing. Don't push to `main` directly.
- Keep PRs focused — this repo favours many small, single-concern PRs.
- **Adversarial self-review on every code PR, before opening it.** Run a
  high-effort review of the diff (the `code-review` skill, or an equivalent
  skeptical read that tries to *break* the change), and fold the confirmed
  findings into the **same** PR. This is not optional and not only for "risky"
  changes — retro-reviews have caught real issues in already-merged PRs (a
  case-inconsistent join that false-flagged tenants; a `%.2g` value misrender).
  Docs-only / config-comment PRs may skip it; anything with runtime behaviour
  does not. Note in the PR body that the review ran and what it found.
- **Never retire a signal/detector on reasoning alone — check the fleet
  first** (`docs/challenge.md` §1.2, D3a). "It fed no decision"
  is not evidence: a log-only signal feeds no decision by construction. Before
  deleting, show two things with the CFM MCP (`edge_error_tail` /
  `cfm_log_tail` / `abuse_shadow`, `node="all"`): that it actually emitted,
  and — if the case is "signal Y already covers it" — that Y's own output
  contains the same events. Zero emissions is a DEPLOYMENT finding, not a
  verdict on the signal.
- After edge-affecting changes, run the relevant runbook/checklist in `docs/`
  before considering the change done.
- Update `CHANGELOG.md` (`[Unreleased]`) as part of the change, per §8.
- Don't create a PR unless explicitly asked.
