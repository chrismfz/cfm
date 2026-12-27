# cfm-lsm — Userspace Behaviour Enforcement

## Status

Sixteen policies ship, all compiled into one BPF object
(`internal/lsm/bpf/cfmlsm.bpf.c`) and listed in `AllPolicies()`
(`internal/lsm/policy.go`). That list is the authoritative scope of
cfm-lsm; anything beyond it needs a separate, named proposal.

- **On in monitor mode, fleet-wide.** The packaged `configs/lsm.conf`
  (installed as `/etc/cfm/lsm.conf`, `%config(noreplace)`) ships
  `enabled = true` with every policy at `mode = monitor`, so every
  install attaches all available policies in monitor mode. That is the
  intended state. The code defaults (`DefaultConf`: `enabled = false`,
  every policy `disabled`) apply only when `lsm.conf` is missing or
  omits a key.
- **Monitor first.** `monitor` reports and never blocks. `enforce`
  returns `-EPERM` from the hook on a match.
- **Enforce-capable:** `CFML-EXEC-001`, `CFML-EXEC-003`,
  `CFML-EXEC-004`, `CFML-EXEC-006`, `CFML-FS-005`, `CFML-FS-007`,
  `CFML-FS-008`, `CFML-NET-002`.
- **Monitor-only telemetry policies:** `CFML-EXEC-005`,
  `CFML-EXEC-007`, `CFML-EXEC-008`, `CFML-BPF-001` (tracepoint hooks:
  the kernel ignores the program's return value), `CFML-CRED-003`
  (`fentry/commit_creds` is a trace probe, not a decision point),
  `CFML-CRED-002`, `CFML-FS-006`, `CFML-OBS-004`
  (LSM hooks where `-EPERM` would break legitimate userspace). The
  single source of truth is `isEnforceCapable`. `cfm lsm enable` and
  the daemon's auto-enable downgrade `mode = enforce` on these to
  `monitor` with a warning.

The enforce/monitor choice is a `volatile const` per policy, rewritten
at load time (`rewriteConstants` in `loader.go`), so it is baked into
the program and costs no runtime branch. Changing a mode needs
`cfm lsm restart` (disable, then enable), which briefly detaches the
programs. Recovery from a false-positive block is `cfm lsm disable`.

`enabled = true` in `lsm.conf` is the durable state. `/sys/fs/bpf` is
RAM-only, so a reboot drops every pin; on start the daemon finds no
pins and runs preflight, load, attach and pin itself. Detection lives
in the kernel and survives daemon restarts and crashes within a boot;
event collection needs the daemon.

Companion kernsec rule `KSEC-LSM-bpf-001` (Tier 2, opt-in with
`state = force` in `/etc/cfm/kernsec.conf`) merges `bpf` into the
existing `lsm=` boot argument without dropping other LSMs. It is needed
where `bpf` is not in the kernel's default LSM list (typically Debian /
Ubuntu) and takes effect on the next reboot.

## Overview

`cfm-lsm` catches the post-exploit consequences of a userspace
compromise: a webshell that execs a payload from memory or from `/tmp`,
a hijacked process that turns into a reverse shell, a web user writing
`/etc/shadow` after a kernel privesc, a dropped setuid binary. These are
invisible to the other CFM layers: `webdetector` has already returned by
the time exec happens, and `kernsec` reduces the kernel surface ahead of
time (sysctls, boot arguments, module blacklists, mount audit) rather
than deciding at runtime.

`cfm-lsm` is not a generic syscall observer (Tetragon's space), not a
replacement for CageFS, LVE or Imunify360 (it sits beside them), and not
an outbound network policy engine (that is the per-uid NFLOG path in
`internal/outbound/`).

## Position in the CFM stack

```
HTTP layer        webdetector / WAF  (request analysis, challenge, block)
                       ↓
Userspace layer   cfm-lsm            (process behaviour at the syscall boundary)
                       ↓
Kernel layer      kernsec            (sysctls, boot args, modules, mounts —
                                      preemptive surface reduction)
```

`cfm-lsm` covers the band between the HTTP request that caused the
compromise and the kernel surface the operator already removed: the
moment a compromised process does what the attacker came for.

## Scope rationale

The first draft proposed fifteen policies across exec, credential,
filesystem, network, rate-limit, self-protection and observability.
Measured against the stacks CFM targets (cPanel + CloudLinux +
KernelCare, DirectAdmin + CloudLinux + KernelCare, Proxmox Debian KVM
ZFS), most duplicated CageFS, LVE, Imunify360 Proactive Defense,
`kernsec` or `internal/outbound/`, and some conflicted with them
(KernelCare / Ksplice module reloads vs a module-load lockdown). The
shipped set keeps the policies no other layer covers; the rejected ones
are recorded under [Out of scope](#out-of-scope-with-rationale).

**Why BPF LSM, in the daemon.** CO-RE BPF loaded by the existing Go
daemon through [`cilium/ebpf`](https://github.com/cilium/ebpf): no
kernel module, no DKMS, no clang on the customer host, `CGO_ENABLED=0`
stays true. A DKMS module across KernelCare-patched RHEL kernels would
be a permanent maintenance tax, and a second daemon would invite version
skew and IPC for no gain.

**Why PHP-function interception is out of scope.** Blocking dangerous
PHP calls happens in the Zend VM, a different layer from kernel LSM
hooks. For hosts without Imunify360 Proactive Defense, that layer is
planned as CFM-managed Snuffleupagus
([`roadmaps/php-runtime-defense.md`](./roadmaps/php-runtime-defense.md));
CFM writes no PHP extension of its own.

**Stack notes.**

- **cPanel / DirectAdmin + CloudLinux.** All policies apply. CageFS
  hides the FS-005 paths from caged users, so an FS-005 event from a
  caged user means caging was bypassed. The watched-uid set comes from
  `/etc/userdomains` (cPanel) or `/etc/virtual/domainowners`
  (DirectAdmin).
- **Proxmox hypervisors.** Little PHP workload; the value is a reverse
  shell, memfd exec, sensitive write or unexpected root credential on
  the hypervisor itself. Admin SSH consoles widen the legitimate
  remote-stdio baseline, so operators there often leave EXEC-003 /
  EXEC-005 disabled.

## Allowlist semantics — read before enabling enforce on any rule

`lsm.conf` has three allowlist primitives:

- `allow_exe` — basename match against the event's filename
  (`filepath.Base` of the bprm path or the exe dentry name).
- `allow_comm` — exact match against `task->comm` (truncated to 15
  characters by the kernel; list the truncated form).
- `allow_path` — directory-prefix match against any argv element of
  `/proc/<pid>/cmdline` at event time.

**Allowlists are a userspace post-filter.** `BuildEventFilter()`
(`internal/lsm/filter.go`) drops matching events in the daemon's drain
goroutine, before the log, notify and kmsg sinks. They do **not** gate
the kernel decision: an enforce-capable program returns `-EPERM` inside
the hook before userspace sees the event, so an allowlisted binary is
still denied in enforce mode. An entry that silences a noisy build in
monitor mode does not stop that build being blocked in enforce mode.
The safe enforce rollout is monitor-mode telemetry that shows zero
legitimate matches on the host, not "allowlist everything first".

**Where each primitive is accepted.** Per-policy sections take
`allow_exe` and `allow_comm`; `allow_path` exists only in the global
`[allow]` section. A global entry applies to every policy that accepts
that primitive. Compiled-in defaults (`DefaultGlobalAllowExe`,
`DefaultGlobalAllowComm`, `DefaultGlobalAllowPath`,
`DefaultPolicyAllowComm` in `conf.go`) merge at lookup time, so an
upgrade over an older `lsm.conf` still gets them. Coverage
(`allowExePolicy` / `allowCommPolicy` / `allowPathPolicy`):

| Rule | allow_exe | allow_comm | allow_path (global) |
|---|:-:|:-:|:-:|
| `CFML-EXEC-003` (reverse shell) | ✓ | ✓ | ✓ |
| `CFML-EXEC-005` (interpreter net stdio) | ✓ | ✓ | ✓ |
| `CFML-EXEC-006` (ephemeral exec) | ✓ | ✓ | ✓ |
| `CFML-CRED-002` (privesc without setuid) | ✓ | ✓ | ✓ |
| `CFML-BPF-001` (BPF use, non-root or web origin) | — | ✓ | — |
| `CFML-OBS-004` (ptrace by web user) | — | ✓ ¹ | — |
| `CFML-FS-005` (sensitive write) | — | ✓ | — |

¹ OBS-004 also has a compiled-in comm list (`DefaultPolicyAllowComm`:
`ps`, `pgrep`, `pkill`, `pidof`, `killall`, the cPanel / CloudLinux API
comms, `cloudlinux-stat`). A comm match only ever hides a ptrace READ:
an event carrying `PTRACE_MODE_ATTACH` always reports, because
`task->comm` is spoofable and none of the listed tools attaches. That
includes operator `allow_comm` lines; to silence a known attach (an
operator gdb'ing a tenant's worker), use `exclude_user` for that
account.

Rules absent from the table (`CFML-EXEC-001` / `004` / `007` / `008`,
`CFML-FS-006` / `007` / `008`, `CFML-CRED-003`, `CFML-NET-002`) ignore
every allowlist entry. A per-policy `allow_exe` / `allow_comm` under
them is a parse error.

**The CRED-002 exception.** CRED-002's `allow_exe` paths are also
`stat()`'d into the BPF map `cfm_setuid_inodes` at adoption and again
every 60 s (an updated binary's new inode). For that rule an allowlisted
path does gate the kernel-side decision.

## Policy catalogue

Every policy defaults to `disabled` in code. "Watched uid" means the
calling task's real uid is in `cfm_watched_uids` (see
[Watched-uid model](#watched-uid-model)). Every LSM-hook program returns
early when an earlier LSM already denied (`ret != 0`).

### `CFML-EXEC-001` — Block exec from memfd

**Hook** `bprm_check_security` · **Enforce** capable · **Gate** none (any uid, root included)

**Catches** `execve` of a file on a tmpfs superblock whose dentry name
starts with `memfd:`, i.e. a `memfd_create()` payload. This is the
canonical fileless step after a webshell downloads a binary into memory.
Legitimate uses on a hosting server are rare.

**FP sources and knobs.** Container start-up on hypervisors (podman /
systemd-nspawn) can exec from anonymous fds. No allowlist applies; the
only knob is the mode. This is the rule to enable first and promote to
enforce after a short monitor window.

### `CFML-EXEC-003` — Reverse shell pattern

**Hook** `bprm_check_security` · **Enforce** capable · **Gate** effective uid ≠ 0

**Catches** an exec where fds 0, 1 and 2 are all `AF_INET` / `AF_INET6`
sockets in `TCP_ESTABLISHED`, whatever the binary (`bash`, `nc`,
`socat`, `python -c`). Unix sockets and listening / connecting sockets
are skipped. Event flag `CFM_LSM_F_REVSHELL_STRICT`. Imunify PD blocks
the PHP call that launches `bash -i >& /dev/tcp/…`; this rule catches
the resulting process, including launchers that never went through PHP.

**Exemptions.** Effective uid 0 returns before the fd walk: root reverse
shells (admin SSH `nc` sessions, inetd-style root services, rescue
shells) emit nothing and are never blocked. There is no watched-uid
gate: any non-root caller with all three fds on remote TCP is reported.
Rare legitimate non-root inetd-style helpers (`spawn(8)` scripts) can be
silenced with `allow_exe` / `allow_comm` / `allow_path`, monitor mode
only.

### `CFML-EXEC-005` — Suspicious interpreter network stdio

**Hook** `bprm_check_security` · **Enforce** monitor-only · **Gate** basename in a fixed set

**Catches** the weak case next to EXEC-003: exactly one or two of fds
0/1/2 are established remote TCP and the exec basename is `sh`, `bash`,
`dash`, `zsh`, `python`, `python3`, `perl`, `php`, `ruby`, `node`, `nc`,
`ncat` or `socat`. All three remote is EXEC-003's event. Flags
`CFM_LSM_F_INTERP_STDIO_WEAK` plus `CFM_LSM_F_STDIO_ONE_REMOTE` or
`CFM_LSM_F_STDIO_TWO_REMOTE`.

**Monitor-only because** the pattern is often legitimate: inetd-style
socket activation, admin one-liners over `nc` / `socat`, live debugging.
It is triage context, not a block. Silence known helpers with
`allow_exe` / `allow_comm` / `allow_path`.

### `CFML-EXEC-004` — Deleted-file exec by web user

**Hook** `bprm_check_security` · **Enforce** capable (current-uid matches only) · **Gate** watched uid, or web-origin task

**Catches** a watched uid executing a file whose inode has link count
zero or whose dentry is unhashed: stage a binary, open it, unlink it to
evade scanners, exec the open file. Flags `CFM_LSM_F_UNLINKED_INODE` /
`CFM_LSM_F_UNHASHED_DENTRY`.

**Web origin.** The program also matches tasks marked web-origin by the
FS-005 tracker (`origin_tracking`). Origin-only matches carry
`CFM_LSM_F_WEB_ORIGIN` and are never blocked, even in enforce mode.

**FP sources.** Panel helpers, backup tools, deploy systems or AV /
updater workflows that exec unlinked files under a watched uid. No
allowlist applies, so confirm a clean monitor baseline before enforce.

### `CFML-EXEC-006` — Web-user exec from ephemeral filesystem

**Hook** `bprm_check_security` · **Enforce** capable · **Gate** watched uid

**Catches** a watched uid executing a binary that is either on a tmpfs
superblock (`/dev/shm`, `/run/user/<uid>/`, `/tmp` on tmpfs; flag
`CFM_LSM_F_TMPFS_BACKED`) or under `/tmp/` or `/var/tmp/` on a non-tmpfs
root such as EL9 / CloudLinux 9 (flag `CFM_LSM_F_EPHEMERAL_DIR`). memfd
payloads are skipped (EXEC-001). This is the execution-phase companion
to Imunify PD's write-phase guard: PD blocks the PHP write to
`/tmp/.<hidden>`, EXEC-006 sees the `execve` if the write got through.
EXEC-004 misses a payload that was not unlinked; this rule does not.

**Depth limit.** The `/tmp` dentry walk is unrolled to 16 levels. A
deeper path fails closed (no match) rather than treating the deepest
dentry reached as the top, which would misread a mid-path `tmp`
directory. The tmpfs check does not depend on depth.

**FP sources and knobs.** Package-manager extractions, cPanel
EasyApache build steps, `ldconfig` re-runs, container helpers. Run
monitor for about a week on a representative host. `allow_exe` /
`allow_comm` / `allow_path` silence those events in monitor mode but
**do not** stop the kernel denying them in enforce mode (see Allowlist
semantics). Promote only when monitor shows no legitimate ephemeral-fs
exec, or when the operator accepts that those workflows break.

### `CFML-FS-005` — Sensitive-file modification by web user

**Hook** `inode_setattr`, `inode_create`, `inode_link`, `inode_unlink`, `inode_rename`, `inode_setxattr`; origin markers on `bprm_check_security`, `task_fix_setuid`, `task_alloc` · **Enforce** capable (current-uid matches on core paths only) · **Gate** watched uid, or web-origin task

**Catches** a watched uid modifying a watched path. The daemon `stat()`s
each path and stores `(fs, inode)` in `cfm_watched_inodes`; for
directories the create / link / rename / unlink hooks match the parent
directory, so `/etc/sudoers.d/backdoor` matches without BPF path walking.
Globs are not supported; missing paths are skipped, so one config can be
shared across cPanel, DirectAdmin, Debian / Ubuntu and EL hosts. This is
the cash-in after any privesc, including kernel 0-days that bypass other
hooks: the attacker still has to write `/etc/shadow`, `/etc/sudoers` or
`authorized_keys` through the normal syscall path.

**The keys are re-synced every 60 s** (`inode_maps_sync.go`; the
same map gates FS-006, which gets the same fix): the
daemon re-stats the paths, puts every current key and deletes every key
no path resolves to any more. Most watched files are replaced by rename
(cPanel rewrites `/etc/passwd`, `/etc/shadow`, `/etc/group` and
`/etc/gshadow` on every account change; useradd, package managers and
editors do the same). Until 2026-12 the map was written only at
activation, so after a rename it kept the OLD inode and lacked the new
one. The new file went unwatched until the next restart, and the freed
inode number, reused by the next file created on that filesystem (an
OPcache `.ZendSem` lock, a WordPress temp file, an nginx cache entry, a
PHP session), raised "sensitive-file modification" alerts for ordinary
writes (earth: ~50 a day). A change shows in `lsm.log` as `watched
inodes refreshed: added=N removed=N`.

**A reused inode number is told apart by its generation** (2026-12-11).
Between a rename and the next sync a file that reuses the old number
matched the old key (earth, 2026-12-10: a CageFS user's `/tmp` sits on
the same ext4 as `/etc`, and an OPcache `.ZendSem` lock took the number
`/etc/shadow` had freed). The sync now also records each watched file's
`i_generation` (read with `FS_IOC_GETVERSION`) in
`cfm_watched_inode_gens`, and FS-005/FS-006 skip a (dev, ino) match
whose live generation differs. ext4 and XFS give a reused number a new
generation. A key with no generation entry (a filesystem without the
ioctl, such as tmpfs or procfs, the selftest's own keys, or a pin set
from before this change) still matches on (dev, ino) alone, as before.
What is left: a watched path replaced by a file whose number and
generation are both new is not watched until the next sync (at most
60 s), as before. The generation is read through an open fd, so the daemon
opens each watched path read-only (nothing is read) once a minute: an
audit rule with `r` on `/etc/shadow`, an `IN_OPEN` inotify watcher or an
on-access scanner sees those opens from `cfm`. A selftest drops the
generation of its own temp files' keys, which can equal a stale key.

**Two path classes** (`internal/lsm/maps.go`):

- **Core, enforceable** (`DefaultCoreSensitivePaths`): `/etc/passwd`,
  `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`.
- **Persistence, monitor-only even in enforce mode**
  (`DefaultPersistencePaths`, plus operator `persistence_path` lines):
  systemd unit dirs, cron dirs and `crontab`, `cron.allow/deny`,
  `at.allow/deny`, `/var/spool/cron{,/crontabs}`, `/etc/sudoers.d`,
  `/etc/pam.d`, `sshd_config{,.d}`, `/root/.ssh`, root's
  `.bashrc` / `.profile`, `/etc/ld.so.preload`, `ld.so.conf{,.d}`,
  `/etc/profile{,.d}`, `/etc/bashrc`, `/etc/bash.bashrc`,
  `/etc/environment`, the cPanel hook / include paths and the
  DirectAdmin custom hook dirs.

```ini
[policy "CFML-FS-005"]
mode = monitor
origin_tracking = monitor           # disabled | monitor (default monitor)
persistence_path = /opt/vendor-panel/hooks
```

**Web-origin tracking** (`origin_tracking`, default `monitor`) uses
task-local storage to mark tasks whose **real** uid is watched, refreshes
the mark on exec and setuid-family transitions, and copies it to children
in `task_alloc`. A later sensitive write still matches after the process
has become uid 0. Origin-only events carry `CFM_LSM_F_WEB_ORIGIN` and are
never blocked.

Only the real uid counts since 2026-12. The effective and fs uid counted
too before, so a root daemon that switches its euid or fsuid to an account
for a moment (cPanel's `xml-api`, `cpwrapd`, `taskrun`, DirectAdmin,
mail delivery) was tagged web origin for good, and its ordinary root
maintenance in `/etc/pam.d`, `/etc/systemd/system` or `/etc/userdomains`
came out as `origin=web` events. A web worker, a process a root launcher
hands to an account for good (`setresuid`), and a web process that later
becomes root are all still tagged: each had the account as its real uid.

**Auth-helper exemption in enforce mode.** The gate keys on the real
uid, so a watched admin running `passwd` or `sudo visudo` still matches.
When the task has euid 0 **and** its comm is in the fixed set in
`cfm_comm_is_trusted_auth_helper` (`sudo`, `sudoedit`, `visudo`, `vipw`,
`vigr`, `passwd`, `chage`, `gpasswd`, `chsh`, `chfn`, `newgrp`,
`pkexec`, `unix_chkpwd`, `usermod`, `useradd`, `userdel`, `groupadd`,
`groupmod`, `groupdel`, `pwconv`, `grpconv`, `pwck`, `grpck`), the event
is still emitted but `-EPERM` is not returned. **This gate is
spoofable**: a task at euid 0 can set its comm to `passwd` with one
`prctl(PR_SET_NAME)`. FS-005 enforce stops opportunistic exploit code,
not a targeted attacker who knows the policy. The event is the real
forensic signal. An `exe_file` inode check would be the stronger gate
(not built).

**FP profile.** Very low on CageFS hosts, low to medium on plain hosts
for current-uid matches. `allow_comm` (per-policy or global) silences
known writers in monitor mode.

### `CFML-FS-006` — Sensitive read via root-owned fd from unprivileged task

**Hook** `file_permission` · **Enforce** monitor-only · **Gate** real uid ≠ 0, euid ≠ 0, `file->f_cred` euid 0, inode in `cfm_watched_inodes`

**Catches** an unprivileged task reading a FS-005 watched inode through
a `struct file` opened by root: the setuid-helper fd-leak class. The
modern variant is the `pidfd_getfd()` exit-window race against
`ssh-keysign` / `chage` / `unix_chkpwd` (Qualys; kernel fix in Linus
commit `31e62c2ebbfd`), which Yama `ptrace_scope=1` lets through because
the attacker is the helper's parent. Older variants: `CLONE_FILES` +
setuid exec, `/proc/<pid>/fd/<n>` with `fs.suid_dumpable=1`.
`file_permission` is the only hook that sees both `current_cred()` and
`file->f_cred`; it runs on every read and write, so the program returns
on uid 0 before any map lookup.

**Relationship to kernsec.** kernsec ships
`kernel.yama.ptrace_scope=2` (`KSEC-SCT-kspp.kernel-006`, Tier 1), which
closes the `pidfd_getfd()` primitive. FS-006 is for hosts that
`state = skip` that rule for same-uid `gdb` / `strace -p` / `py-spy`,
and for future fd-leak variants that do not go through ptrace.

**Monitor-only because** PAM chains do exactly this legitimately:
`passwd`, `pkexec`, `sudo`, `unix_chkpwd`, dovecot-auth workers and
postfix workers open the watched files as root and read them after
dropping privileges. Denying would break authentication. The legitimate
`(comm, exe inode)` set varies by distro, PAM stack, MTA and panel, so
any enforce allowlist would have to be built from production telemetry.
Expect mid-volume events on hosts with interactive `su`, `sshd` password
auth or `crond` PAM sessions.

### `CFML-FS-007` — Privilege-primitive install by web user

**Hook** `inode_setattr`, `inode_setxattr` · **Enforce** capable · **Gate** watched uid

**Catches** a watched uid setting the suid / sgid bit (`chmod 4755`) or
writing `security.capability` (`setcap`) on any file. Flags
`CFM_LSM_F_PRIV_SUID`, `_SGID`, `_FILECAP`. This is the persistence
install step; CRED-002 catches the later use. There is no watched-inode
gate: the primitive itself is the signal.

**Directories are skipped** (since 2026-12, in the BPF program).
`S_ISGID` on a directory only makes new entries inherit its group, and
the kernel ignores `S_ISUID` on one, so neither is a privilege
primitive. Every FS-007 event of the 2026-11/12 fleet read was one:
WordPress's `uploads/YYYY/MM`, LiteSpeed's `lscache/0-f`, TYPO3's cache
directories, created under an sgid parent.

**Enforce** is safe in principle (no legitimate workflow has a web-class
uid set suid or file caps); `chmod` / `setxattr` get `-EPERM` and the
primitive never lands. No allowlist applies.

### `CFML-FS-008` — Write to a sensitive kernel knob

**Hook** `file_permission` (write / append only) · **Enforce** capable · **Gate** inode in `cfm_kernel_knob_inodes`; comm not trusted

**Catches** a write to `/proc/sys/kernel/core_pattern`,
`/proc/sys/kernel/modprobe_path`, `/proc/sys/kernel/hotplug`,
`/proc/sysrq-trigger`, `/sys/kernel/uevent_helper` or
`/proc/sys/fs/binfmt_misc/register` (`DefaultKernelKnobPaths`): the
pivots public kernel exploits use once they have a write primitive.
Paths absent on the running kernel are skipped. There is **no**
watched-uid gate: any writer, root included, is reported unless its comm
is `cfm`, `sysctl`, `systemd-sysctl` or `systemd`.

**Enforce** is capable but needs a monitor window first: an unexpected
legitimate writer would fail silently. No allowlist applies.

### `CFML-CRED-002` — Privilege escalation without setuid path

**Hook** `task_fix_setuid` · **Enforce** monitor-only · **Gate** euid non-root → root

**Catches** a setuid-family syscall that takes euid from non-zero to 0
in a process whose `mm->exe_file` does not carry the suid bit: the
fingerprint of an exploit that installed root and pivots through
`setresuid(0,0,0)`. A task whose old real or saved uid is 0 is skipped:
it already held root and is taking back an euid it dropped on purpose
(privilege separation). Every one of the fleet's ~1 640 CRED-002 events
of 2026-11/12 was that shape (`whostmgr`, `cagefs_enter_user`,
Passenger, DirectAdmin, `unattended-upgrades`, all `user=root`); the
threat, a tenant's real and saved uid gaining euid 0, is not. CRED-003
skips `old_uid == 0` the same way. The cost: code injected into such a
privilege-separated root daemon while its euid is an account can take
root back with `seteuid(0)` unseen by CRED-002 (the kernel lets it, and
at this hook it is identical to the daemon's own regain); its next step
is what the EXEC and FS policies watch. The program then checks the exe inode's live mode
(`S_ISUID`), which stays correct across package upgrades, then falls
back to `cfm_setuid_inodes`: the `allow_exe` paths, for a binary that
reaches euid 0 without a suid bit while its real and saved uid are not
0. The daemons the list was built for (`directadmin`, `cpanel`,
lvestats) run with real uid 0 and are now skipped before it, so the map
is under review for retirement once the fleet shows it suppresses
nothing. No watched-uid gate.

**The trust map holds `allow_exe` only, re-synced every 60 s**
(`inode_maps_sync.go`). Until 2026-12 it also held a start-time walk of
every suid-bit file under `/usr/bin`, `/usr/sbin`, `/usr/libexec`,
`/bin`, `/sbin`, and it was written only at activation. Both were wrong
after a package update, which renames a new binary into place:

- a suid binary returns at the live check, so its walked key could only
  ever match an inode that had LOST the bit — the old sudo / su / exim
  inode, reused by whatever file the filesystem created next. A dropper
  that got that number would have reached root through `setresuid(0,…)`
  with no CRED-002 event;
- an updated panel binary (`directadmin`, `cpanel`) lost its trust until
  a restart (false positives), while its old inode stayed trusted.

A change shows in `lsm.log` as `setuid inodes refreshed: added=N
removed=N`. `TestCRED002LiveSuidCheckPrecedesSetuidMap` pins the order
the change relies on (live check before the map lookup).

**Hook choice.** `cred_prepare` runs before the caller sets
`new->euid`, so a non-root → root test there can never match;
`task_fix_setuid` runs after. This hook does not see a direct
`commit_creds()` install; that is CRED-003.

**Monitor-only because** denying a credential transition can wedge
systemd helpers and pkexec mid-transition. The packaged `lsm.conf`
carries per-policy `allow_exe` / `allow_comm` entries for known panel
and `sssd` paths.

### `CFML-CRED-003` — Direct root credential install

**Hook** `fentry/commit_creds` · **Enforce** monitor-only · **Gate** non-root → uid and euid 0

**Catches** `commit_creds()` installing root credentials for a task
whose current uid and euid are non-zero, when that cred pointer was not
just seen by `task_fix_setuid` (CRED-002 owns those). This is the
`commit_creds(prepare_kernel_cred(NULL))` kernel-exploit path. Flag
`CFM_LSM_F_DIRECT_CRED_INSTALL`. Enable it together with CRED-002.

**Monitor-only because** `fentry` is tracing, not a decision point. If
`commit_creds` is not a usable tracing target, or the kernel lacks
task-local storage, preflight reports only this policy (and CRED-002 for
the latter) unavailable.

### `CFML-EXEC-007` — Kernel module load by non-trusted comm

**Hook** `tracepoint/syscalls/sys_enter_{init,finit}_module` · **Enforce** monitor-only · **Gate** comm not trusted, or watched uid

**Catches** a module load whose comm is not `modprobe`, `insmod`,
`kmod`, `systemd`, `systemd-modules` (truncated
`systemd-modules-load`) or `systemd-udevd`, or any load from a watched
uid (comm spoofing). Rootkit-installer telemetry.

**Monitor-only because** the kernel ignores a tracepoint program's
return value. kernsec does not manage `kernel.modules_disabled` (it
needs a late unit after CFM loads its own modules, and live-patch agents
load modules post-boot).

### `CFML-EXEC-008` — kexec load by non-trusted comm

**Hook** `tracepoint/syscalls/sys_enter_{kexec_load,kexec_file_load}` · **Enforce** monitor-only · **Gate** comm not `kexec` / `systemctl`, or watched uid

**Catches** loading a replacement kernel post-boot, a persistence path
that bypasses firmware and on-disk kernel audits.

**Monitor-only because** it is a tracepoint. The block is kernsec's
`kernel.kexec_load_disabled=1` (`KSEC-SCT-kspp.kexec-001`, Tier 1,
skipped on kdump hosts). Preflight reports the policy unavailable when
the kexec tracepoints are not exposed.

### `CFML-BPF-001` — BPF use by unprivileged or web-origin task

**Hook** `tracepoint/syscalls/sys_enter_bpf` · **Enforce** monitor-only · **Gate** `BPF_MAP_CREATE` / `BPF_PROG_LOAD`; real uid not 0, or web origin

**Catches** a BPF map or program created by any non-root user, watched or
not (a hacked `redis` counts, and so does an account created after the
daemon filled `cfm_watched_uids`), and by a root process that started under
a watched uid: a site's exploit that has just become root. The second leg
uses FS-005's web-origin tag, so it needs `origin_tracking`. (CloudLinux 8's
4.18 cannot attach this policy at all: no perf-event links.) `CFM_LSM_F_WEB_ORIGIN` (`origin=web`)
marks a watched uid or that tag. No site user has a reason to load BPF, and
the attempt is a kernel-exploit step even where
`kernel.unprivileged_bpf_disabled` refuses it. The filename field is
`BPF_MAP_CREATE` or `BPF_PROG_LOAD`.

**Any other root caller is not reported** (since 2026-12). Until then
every caller outside a small comm list was. On the hosting nodes' kept
logs all of those events (~3 500 on rigel, titan and speedhost) were
Imunify360's agents as root, ~2 170 mails a week.

**No general comm list applies.** A process sets its own comm, and in a
user namespace its `/proc/<pid>/exe` too, so `[allow]` `allow_comm` and its
defaults (`systemd`, `runc`, …) are not read for this policy; only
`allow_comm` in its own section is (`AllowCommFor`). Two callers are
skipped, neither by comm alone (`expectedBPFUser`): `systemd-networkd`
under its own service account, and this `cfm` binary as root (every start
probes the kernel's BPF features, and `sudo cfm` from an admin's login is a
web-origin root task).

**A user's own `systemd --user` is logged, not mailed.** Each start loads
one BPF program to see whether it can (measured on EL9 and EL10), so every
login would mail. It is recognised by comm, systemd's binary and the
`user@<uid>.service` cgroup together (`userManagerBPF`, `disposition.go`),
and it stays in `lsm.log` (`disposition=log_only`).

**FP sources.** An admin who logs in as a watched uid and runs a BPF tool
through `sudo` (`bpftool`, `bpftrace`, a container). Broad unprivileged-BPF
reduction is kernsec's job (`kernel.unprivileged_bpf_disabled`, JIT
hardening).

**The command is read through `struct syscall_trace_enter`** (CO-RE),
the context of a per-syscall tracepoint. Until 2026-12-11 it was read
through `trace_event_raw_sys_enter`, the context of
`raw_syscalls/sys_enter`. The two agree only while `struct trace_entry`
is 8 bytes: RHEL 9's kernel adds `preempt_lazy_count` to it, so on EL9
the read returned bpf()'s `uattr` pointer, no call matched, and BPF-001
never fired (speedhost, rigel, titan: zero events, and a selftest FAIL).
Measured on speedhost (5.14.0-741) with a probe on the same tracepoint:
the old read gave a user pointer, the new one the real command (0 for
`BPF_MAP_CREATE`, 5 for `BPF_PROG_LOAD`). Any new code that reads a
`sys_enter_<name>` argument must use `cfm_sys_enter_arg0` or the same
struct, never `trace_event_raw_sys_enter`, and as one unconditional load:
a `bpf_core_type_exists()` fallback let clang turn the two candidate
loads into `ctx + offset`, which the verifier refuses, and with it the
whole object failed to load (cfm-lsm down on every node with
2026.12.13). No CI test runs the verifier, so load-test a BPF change on
a real kernel of each family (EL8/CloudLinux 8, EL9, EL10) before it
ships, preparing the object the way `NewLoader` does: leave out the
wrong-arity setattr/setxattr variant (`lsmDriftVariants`) and, on a
kernel without task storage, the task-storage maps' users. A plain
`bpftool prog loadall` loads every variant and fails on the wrong-arity
one on every kernel, before it reaches the rest, so it proves nothing.
Compare against the previous release's object: it must load where the
new one is tried.

### `CFML-OBS-004` — ptrace from web-class user

**Hook** `ptrace_access_check` · **Enforce** monitor-only · **Gate** watched uid; target ≠ self

**Catches** a watched uid ptracing another task (`PTRACE_MODE_READ` or
`_ATTACH`): a compromised vhost user reading or injecting into a sibling
PHP-FPM worker or cron job. Flags `CFM_LSM_F_PTRACE_READ`, `_ATTACH`,
`_SAMEUID` (cross-uid is the higher-severity case). The event carries
the target's pid and euid (`target_pid=` / `target_uid=`).

**Coverage depends on Yama.** BPF is last in the LSM chain (kernsec's
`bpf` merge appends it). On `ptrace_scope ≤ 1` hosts OBS-004 sees every
attempt. With kernsec's `ptrace_scope=2` applied, Yama denies first and
OBS-004 never sees those attempts; the kernel block is the protection
there. CloudLinux's `kernel.user_ptrace=0` does the same for a non-root
`PTRACE_ATTACH`: the kernel refuses it before any LSM hook runs. Neither
refuses a `PTRACE_MODE_READ` access (a `/proc/<pid>/environ` read), so
OBS-004 still sees every read on those hosts.

**FP sources.** Reading `/proc/<pid>/{stat,exe,status}` goes through
`ptrace_may_access`, so every process lister trips the hook once per
target. The compiled-in comm list covers them (see Allowlist
semantics); a READ by a listed comm is hidden, an ATTACH never is. Notify
mail for OBS-004 is keyed on caller identity, so one sweep is one mail
(see [Event enrichment](#event-enrichment--making-an-alert-actionable)).

**Mail only for an attach, a cross-uid read or a suspicious caller**
(`disposition.go`, `suspicion.go`, since 2026-12). Reading
`/proc/<pid>/…` goes through `ptrace_may_access`, so every process lister
and supervisor fires OBS-004 once per target: `ps`, `top`, `w`, `ss`, `killall`, LiteSpeed's `lsphp` checking its parent,
CloudLinux's `cloudlinux-top` and `redis_reloader`, an IDE's keeper
(Google Antigravity's `agy-keeper`, ~11 000 a day from one account). The
fleet's 2026-11/12 month had ~180 000 OBS-004 events and every one was a
same-uid read: no attach, no cross-uid read. A per-tool comm list could
not keep up, so the rule changed: a **read of a process of the caller's
own uid** (read bit, no attach bit, `sameuid=1`) is logged, never mailed.
It still goes to `lsm.log` (`disposition=log_only`), kmsg and the alert
log (as `muted`). An attach, a read of another uid's process, or an event
with neither mode bit still notifies.

**A same-uid read is mailed after all when its caller looks like an
attacker's** (`suspicionOf`; the log line and the subject carry
`suspicious=<reason>`, the mail a sample line with the command):

| Reason | Caller |
|---|---|
| `suid_search` | `find … -perm` with a setuid / setgid mode (`-4000`, `/6000`, `-u=s`), or `getcap -r` |
| `dropper_named_php` | an `lsphp` worker whose script has a generated name: a 10-digit unix time before `.php` (`home-1794275434.php`) or a lone 6-digit hex token (`admin_4b6168.php`) |
| `interactive_shell` | a shell whose only argument is `-i`, as the caller or its parent |

They come from what attackers ran on the fleet: `find / -perm -4000` from
a web shell on virgo (2026-12-25), logged and never mailed, and the
generated names on rigel and earth. Run over the OBS-004 lines kept on
2026-12-27 on rigel, titan, orion, virgo and earth, they match those and no
tenant's own reader (`interactive_shell` matched nothing there: it is
written from the shape `bash -i` alone). "A command started by PHP" is not
one of them: a site on orion runs `killall latex` through bash, ~6 000
events in six weeks. They need `[events]` enrichment (the caller's
cmdline), and a caller that exited before the daemon read it is logged
only. So is one whose pid another account's process has taken by then: the
command read must belong to the event's uid (`readCallerCmdlines`). A read by a comm on the allowlist (`ps`, `pgrep`, …) is dropped
before this check, so `ps` in a reverse shell sends nothing.

Log-only events count against their own rate bucket per caller uid
(`logOnlyRateKey`): they can never use up OBS-004's notified cap, and
one account's flood can never use up the log budget of another account.
A suspicious caller is recognised before the cap and has a bucket of its
own, so an account's other reads cannot hide it either.
They are deliberately NOT dropped: the script in the cmdline of exactly
such an event (`lsphp:/home/…/sag.php`) is how a web shell on rigel was
found in 2026-11. The compiled-in comm list (`DefaultPolicyAllowComm`)
stays as a log-volume filter for the plain listers, and is frozen: a new
tool needs no entry.

**Monitor-only because** Yama is the block layer, and denying here
would break operators debugging a tenant's worker with `gdb`.

### `CFML-NET-002` — Raw / packet socket from web-class user

**Hook** `socket_create` · **Enforce** capable · **Gate** user socket; `AF_PACKET`, or `AF_INET`/`AF_INET6` + `SOCK_RAW`; watched real uid; euid ≠ 0

**Catches** a scanner, sniffer or spoofing tool dropped by a compromised
vhost user. The filename field is `proto=NN`.

**FP sources.** Unprivileged ping (`SOCK_DGRAM`) never matches, and
legacy setuid-root `ping` is skipped by the euid 0 check. A
file-capability `ping` / `traceroute` / `mtr` (`cap_net_raw+ep`, common
on Debian / Ubuntu / EL9+) runs at the user's euid and **does** match.
No allowlist applies. Keep the rule in monitor and triage those, or open
`net.ipv4.ping_group_range` so iputils uses `SOCK_DGRAM`. Enforce only
where vhost users do not run cap_net_raw binaries.

## Event enrichment — making an alert actionable

The ringbuf event (`internal/lsm/events.go`, 124 bytes) carries
pid / tgid / uid / gid, the 16-byte `comm`, a 64-byte policy-specific
`filename`, flags, and `ppid` / `aux_pid` / `aux_uid`. `comm` is
spoofable and the process is often gone by the time someone reads the
alert, so the daemon reads the caller's `/proc` within milliseconds of
the event (`emitNotify` → `gatherEnrichment` in `procsnap.go`). All of
it is best-effort and bounded, and controlled from `[events]` in
`lsm.conf`; every knob defaults on, and an older `lsm.conf` inherits the
defaults.

| Knob | Default | Adds |
|---|---|---|
| `detect_rate_per_min` | 30 | Per-policy cap on log + notify emissions; drops are summarised (`lsm_detect_summary`). The decision is made before any `/proc` work. |
| `enrich` | on | Caller snapshot: user, real `exe` (with `(deleted)`), `cwd`, `cmdline`, ppid with parent comm / exe, `loginuid`. For an exited caller the parent comes from the in-kernel `ppid`, so the launcher survives (best-effort if the parent's pid was recycled). |
| `enrich_hash` | on | SHA-256 of the exe bytes via `/proc/<pid>/exe` (works for an unlinked binary). |
| `enrich_peers` | on | Every process with the caller's real uid (pid, comm, real exe): the swarm a compromised account runs under spoofed comms. Skipped for uid 0. |
| `enrich_capture` | on | Copies a suspicious exe (unlinked, or on `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`; not `/home`) to `capture_dir` (default `/var/lib/cfm/lsm/capture`) as `<sha256>.bin`, `0600`, deduplicated, capped per event and by a file count. Covers the caller and suspicious peers. |

**Where it lands.** The full per-event line goes to
`/var/log/cfm/lsm.log` (`LSM_LOG_FILE` in `cfm.conf`). Notify events are
`kind=lsm_detect`, `section=lsm`. For `CFML-OBS-004` only, the notify
reason is caller-identity-stable (title, uid, comm, exe / short sha, no
pid or target), so the deduper collapses a `/proc` sweep into one mail
(`collapsesToCallerIdentity` in `lifecycle.go`). Other policies keep
the per-event reason. `[kmsg]` (`state_transitions`, `detect_events`,
`detect_rate_per_min`, default 10) writes ALIVE / ADOPT / STATE / ISSUE
and DETECT lines to the kernel log, visible in `dmesg` and
`journalctl -k`.

**Injection-safe.** Exe paths, cwd, comm and peer paths are
attacker-controlled and may contain newlines; composed lines go through
`stripCtl` so a crafted path cannot forge a log line or break the mail.

**Cost.** Snapshots are cached per pid (keyed with start time, so a
recycled pid is never served stale data), rosters per uid, captures per
exe path. Hashing and capture read at most 32 MiB synchronously on the
drain goroutine.

**Wire-format guardrails.** The Go parser accepts the 112-byte base and
reads the tail when present, so it can drain a ringbuf pinned by an
older build until the version marker forces a re-pin.
`TestBPFEventStructMatchesWireSize` checks the C struct size against
`wireEventSize`; `TestBPFEmitSitesInitializeTail` checks that every
reserve site calls `cfm_event_fill_kin()`. CI does not run the BPF
verifier, so after deploying a build that changed BPF code, confirm it
loads with `cfm lsm status`: a verifier rejection fails the whole object.

**Not a security boundary.** Enrichment is forensics. `comm` and argv
can be faked; the `exe` inode, its SHA-256 and the captured image
cannot, which is why they are the high-value fields.

## Out of scope (with rationale)

These are standing decisions, not TODOs. A policy beyond the catalogue
needs its own named proposal.

- **`CFML-EXEC-002` (Trusted Path Execution).** Composer, npm, pip,
  yarn, wp-cli, drush and cPanel's installer exec from user-writable
  directories; the allowlist would be a permanent treadmill. The
  realistic vector (PHP execs a dropped binary) is covered by Imunify PD,
  CageFS, kernsec's `noexec` mount audit and now EXEC-006.
- **`CFML-OBS-001` (ptrace lockdown).** kernsec ships
  `kernel.yama.ptrace_scope=2` (`KSEC-SCT-kspp.kernel-006`, Tier 1). A
  sysctl does this without a new hook. OBS-004 is the telemetry beside
  it.
- **`CFML-NET-001` (outbound per vhost).** `internal/outbound/` already
  observes outbound traffic per uid over NFLOG with thresholds and
  forensics, and works without DKMS. Promoting that path is the right
  home, not a parallel BPF implementation.
- **`CFML-FS-001` (SSH backdoor injection), `CFML-FS-002` (cron
  persistence).** A compromised PHP worker on CloudLinux is inside
  CageFS and cannot reach other users' `~/.ssh` or cron. The host-level
  part (`/root/.ssh`, cron dirs) is covered by FS-005's persistence
  paths.
- **`CFML-FS-003` (web-root suspicious file creation).** Correlating a
  `.php` drop with a suspicious POST is HTTP-layer logic for
  `webdetector`; an LSM hook would only emit. Revisited as a design
  proposal, not shipped: [`lsm-php-drop-detection.md`](./lsm-php-drop-detection.md)
  (`CFML-FS-009`), with the hook only emitting and the daemon scanning,
  attributing and deciding.
- **`CFML-CRED-001` (capability watch).** LVE and CageFS constrain the
  per-user capability surface; the root-credential cash-in is CRED-002 /
  CRED-003.
- **`CFML-CRED-004` (capability-set raise by a web user), retired
  2026-12.** It watched `commit_creds` for new ambient / inheritable
  bits. systemd does exactly that each time it starts a service as an
  unprivileged user with `AmbientCapabilities=`: 4 272 events in the
  fleet's kept logs, all of them systemd on two nodes (~3 960 mails a
  week), none on a hosting node. The gain it watched for also has no
  source there: a site user holds no capability to raise. A section for
  it in an existing `lsm.conf` is skipped (`retiredPolicies`,
  `policy.go`), and its BPF id 19 is never reused.
- **`CFML-RATE-001`, `CFML-RATE-002` (segfault / fork rate).** LVE owns
  per-user resource limits on CloudLinux; carrying rate-limit machinery
  for two host classes is not worth it.
- **`CFML-SELF-001` (CFM self-protection).** A `fanotify` watch on the
  CFM binary and config tree gives the same signal more cheaply than an
  LSM hook.
- **`CFML-SELF-002` (module-load lockdown).** Conflicts with KernelCare
  and Ksplice live-patch module loads, a core part of the target stack;
  the whitelist of live-patch module names would be brittle. EXEC-007
  observes module loads without blocking them.

## Architecture

`cfm-lsm` is an in-binary subsystem, like `internal/outbound/` and
`internal/kernsec/`: no separate daemon, no log file another process
tails.

### Build model — no CGO, no clang on the install target

- BPF C lives in `internal/lsm/bpf/` (`cfmlsm.bpf.c`, `common.bpf.h`,
  committed CO-RE `vmlinux.h`).
- `bpf2go` (`bpf_generate.go`, run by `make bpf`) compiles it with clang
  into `cfmlsm_{x86,arm64}_bpfel.{go,o}`, which are committed.
- `cilium/ebpf` is pure Go and talks to the kernel through `bpf(2)`, so
  `CGO_ENABLED=0` holds. At runtime it CO-RE-relocates the embedded
  object for the running kernel. No clang or kernel headers on the host.
- `make build` runs `verify-bpf-bindings`; `make release` regenerates
  the objects. Do not bypass either: stale bytecode ships otherwise.
- Contributors who change BPF C need clang and libbpf-dev (plus
  `bpftool` for debugging). Everyone else needs nothing extra.

### In-tree layout

```
internal/lsm/
├── bpf/cfmlsm.bpf.c, common.bpf.h, vmlinux.h
├── cfmlsm_{x86,arm64}_bpfel.{go,o}   # bpf2go output
├── policy.go        # PolicyID constants, AllPolicies(), isEnforceCapable
├── conf.go          # lsm.conf parser + FormatConf writer, compiled-in allowlists
├── loader.go        # NewLoader / AdoptPinned / UnpinAll, programsFor, pin names
├── btfprobe.go      # per-kernel program variant picks (BTF drift)
├── perflink_probe.go# tracepoint policies vs kernels without perf links
├── maps.go          # watched uids / inodes, setuid inodes, kernel knobs
├── enable.go        # `cfm lsm enable`
├── lifecycle.go     # daemon auto-enable / adopt, drain, notify
├── events.go        # wire format parser
├── filter.go        # userspace allowlist post-filter
├── procsnap.go      # /proc enrichment and capture
├── eventsink.go     # rate cap + log/notify emission
├── kmsg.go          # /dev/kmsg lines
├── preflight.go, probe.go, status.go, preview.go, cli.go, init.go
└── version_marker.go
```

End-to-end PoC scenarios for every policy live in `tests/lsm-poc/`
(test hosts only; see its README).

### Runtime — single daemon, single unit, single config

The subsystem runs inside `cfm.service`. The ringbuf reader is a
goroutine; events go to the LSM log, the notify pipeline and kmsg. One
config file, `/etc/cfm/lsm.conf`.

### Privileges

Loading needs `CAP_BPF` + `CAP_PERFMON`, or `CAP_SYS_ADMIN`. The daemon
runs as root. If it ever drops privileges, the clean split is a one-shot
loader helper that attaches and exits, not a second long-running daemon.

### Config

`/etc/cfm/lsm.conf`, INI-style like `kernsec.conf`. Keys
(`ParseConf` in `conf.go`; unknown keys are parse errors):

| Section | Keys |
|---|---|
| top level | `enabled`, `watched_uid_fallback_min`, `exclude_user`, `exclude_uid`, `exclude_gid` (the three exclude keys repeat) |
| `[policy "<ID>"]` | `mode` (`disabled` / `monitor` / `enforce`); `allow_exe`, `allow_comm` where accepted; FS-005 only: `origin_tracking`, `persistence_path` |
| `[allow]` | `allow_exe`, `allow_comm`, `allow_path` |
| `[kmsg]` | `state_transitions`, `detect_events`, `detect_rate_per_min` |
| `[events]` | `detect_rate_per_min`, `enrich`, `enrich_hash`, `enrich_peers`, `enrich_capture`, `capture_dir` |

`FormatConf` renders the per-mode comment from `isEnforceCapable`. The
file is `0600 root` because it shows which policies are active.

### Watched-uid model

`CFML-FS-005`, `CFML-FS-007`, `CFML-EXEC-004`, `CFML-EXEC-006`,
`CFML-NET-002` and `CFML-OBS-004` gate on `cfm_watched_uids`;
`CFML-EXEC-007` and `CFML-EXEC-008` use it to override their trusted-comm
lists, and `CFML-BPF-001` to tag `origin=web`. The set is built at adoption
from three additive layers (`maps.go`):

1. **Static names**, always applied: `apache`, `nginx`, `www-data`,
   `http`, `httpd`, `lighttpd`, `caddy`, `tomcat`, `php`, `lsphp`,
   `proxy`, `nobody`, plus the `alt-php-` / `alt-php-fpm-` prefixes.
2. **Panel manifests**, best-effort: owners in `/etc/userdomains`
   (cPanel) and `/etc/virtual/domainowners` (DirectAdmin).
3. **`watched_uid_fallback_min`**: every `/etc/passwd` uid at or above
   it. Default `1000` (the `UID_MIN` convention), which includes admin
   accounts; `0` disables the layer. `-1` (the removed "auto" mode) is a
   deprecated alias for `1000` with a one-time warning. Auto was removed
   because an admin account created before the panel was missing from
   the manifest and silently went unwatched.

Then the excludes apply, to every layer:

```ini
watched_uid_fallback_min = 1000
exclude_user = chris        # resolved at adoption; missing names skip
exclude_uid  = 1001
exclude_gid  = 10           # /etc/passwd PRIMARY gid only
```

A uid is excluded if any list matches. `exclude_user = apache`, or an
`exclude_gid` that catches apache's primary group, drops apache too.
`exclude_gid` does not read supplementary groups in `/etc/group`. Check
the result with
`bpftool map dump pinned /sys/fs/bpf/cfm/maps/cfm_watched_uids` after
`cfm lsm restart`. The model fails closed: new accounts are watched
until explicitly excluded.

## How it works — lifecycle, CLI, and kernel preflight

Detection (BPF programs on kernel hooks) is separate from collection
(the daemon draining the ringbuf). Block decisions happen in the kernel
whether or not userspace is alive.

### Default state — on, monitor

The shipped `lsm.conf` has `enabled = true` and every policy at
`monitor`. With no `lsm.conf`, or `enabled = false`, nothing attaches. With
`enabled = true` the daemon auto-enables on start and on each
config-reload tick when no pins exist. Only `cfm lsm disable` detaches.

### Kernel preflight

`RunPreflight` (`preflight.go`) runs seven component-wide checks.
`cfm lsm status` shows each with PASS / FAIL / UNKNOWN and a remediation
hint; `status --check` exits non-zero on a FAIL.

1. **`kernel-version`** — informational only. RHEL-family vendor kernels
   backport BPF LSM to 4.18, so a version compare is the wrong test.
2. **`kernel-config`** — `CONFIG_BPF_LSM=y` from `/proc/config.gz` or
   `/boot/config-$(uname -r)`. Necessary, not sufficient.
3. **`bpf-in-lsm-list`** — `bpf` in `/sys/kernel/security/lsm`. EL
   kernels include it by default; Debian / Ubuntu usually need it added
   to `lsm=` (the remediation prints the line for the detected
   bootloader; kernsec `KSEC-LSM-bpf-001` can do it).
4. **`btf-available`** — `/sys/kernel/btf/vmlinux` (CO-RE).
5. **`capabilities`** — `CAP_SYS_ADMIN`, or `CAP_BPF` + `CAP_PERFMON`.
6. **`bpffs-mounted`** — `/sys/fs/bpf` is type `bpf`. The only FAIL the
   daemon treats as transient.
7. **`bpf-lsm-program-type`** — the authoritative gate: a tiny
   `BPF_PROG_TYPE_LSM` load. Some CloudLinux 8 lve kernels set
   `CONFIG_BPF_LSM=y` but reject the program type here.

The remediation text names the accepting targets: AlmaLinux 8.6+ / 9+ /
10, CloudLinux 9+, RHEL 9+, Debian 12+, Ubuntu 22.04+.

**Per-policy availability** is reported separately and never fails the
component; the rest attaches:

- **`CFML-CRED-002`, `CFML-CRED-003`** — need task-local storage maps
  (`BPF_MAP_TYPE_TASK_STORAGE`, upstream 5.11). Without them the loader
  swaps both task-storage maps for placeholders
  (`selectTaskStorageVariant`), drops these two policies and turns off
  FS-005 origin tracking; FS-005's inode hooks still attach.
- **`CFML-CRED-003`** — `commit_creds` must be a usable tracing target.
- **`CFML-EXEC-008`** — the kexec syscall tracepoints must exist.
- **`CFML-BPF-001`, `CFML-EXEC-007`, `CFML-EXEC-008`** — need BPF
  perf-event links (upstream 5.15; EL9's 5.14 backports them). Without
  them the tracepoint attachment cannot be pinned, so these three are
  reported unavailable (`perflink_probe.go`). This is the state of the
  CloudLinux 8 lve 4.18 fleet hosts, which run the remaining policies.

An inconclusive probe (for example EPERM without caps) counts as
available; the loader makes the final call.

After a failed fresh activation (preflight FAIL, load or attach error)
the daemon backs off 1 minute, doubling to 30 minutes, instead of
retrying every tick. Adopting pins created by `cfm lsm enable` is never
gated.

### CLI surface

`RunCLI` in `internal/lsm/cli.go`:

| Command | Behaviour |
|---|---|
| `cfm lsm` | Alias for `status`. |
| `cfm lsm status [--json] [--check]` | Preflight, `lsm.conf` state and live pinned state. Read-only. |
| `cfm lsm preview` | What `enable` would attach for this conf and kernel. Read-only. |
| `cfm lsm probe [-v]` | Attach briefly and detach, to verify the kernel accepts the programs. `-v` shows the BTF drift-variant picks. Needs root. |
| `cfm lsm enable [--yes]` | Load, attach and pin under `/sys/fs/bpf/cfm/`. Prompts when any policy is `enforce`; `--yes` skips the prompt. Needs root. |
| `cfm lsm disable` | Remove every pin; the kernel detaches the programs. Needs root. |
| `cfm lsm restart [--yes]` | Disable (no-op if not enabled), then enable. Picks up mode, allowlist, `[events]` and `[kmsg]` changes. Needs root. |
| `cfm lsm init` | Preflight, enable, status. Requires `/etc/cfm/lsm.conf`. Skips enable when already pinned. |
| `cfm lsm selftest [--user nobody] [--policy FS-005,…] [--json] [--wait 5s]` (wait at most 1m) | Make every attached policy fire once with a harmless trigger and check the daemon logged it (see [Selftest](#selftest--proving-each-policy-fires)). Exits 1 when a policy failed. Needs root and a running daemon. |
| `cfm lsm help` | Usage. |

### Two-process model

Either process can create the pins:

**The CLI** (`cfm lsm enable` / `restart` / `init`) loads the object,
attaches each enabled policy's programs, pins programs, the ringbuf and
the daemon-populated maps under `/sys/fs/bpf/cfm/`, and exits. The bpffs
entries hold their own kernel references, so the programs stay attached
with no process holding an fd.

**The daemon** (`lifecycle.go`) checks on every config-reload tick that
`enabled = true`. If pins exist it adopts them (`AdoptPinned`), refreshes
the maps (new accounts, new setuid binaries), and starts the drain
goroutine that feeds the log, notify and kmsg. If none exist it runs
preflight and creates them itself. The activation runs in its own
goroutine, never on the daemon's main tick loop: a refresh can wait on the
kernel for minutes (below). Daemon shutdown closes its fds; the pinned
programs stay attached.

### Upgrades: when the pins are rebuilt, and how they are torn down

`/var/lib/cfm/lsm-build-version` records the build that pinned and, since
2026-12-20, a digest of its BPF (`RunningBPFDigest`: sha256 of the embedded
object plus `bpfLoaderGeneration`). On a daemon start after an upgrade:

- **same BPF digest, whatever the build: the pins are adopted** and the
  marker is restamped. Most releases do not touch the BPF, so most upgrades
  tear nothing down (`lsm.log`: `build changed but its BPF did not`).
- **BPF changed**, or a marker from before the digest with a different
  build: the old pins are torn down and the new BPF is loaded.

Bump `bpfLoaderGeneration` (`bpf_digest.go`) in a change to the load-time
logic that shapes the pinned state without changing the object: which
program a policy attaches, the constants rewritten at load, the pin names,
the layout the daemon writes into the maps.

**The teardown is paced, one link at a time** (`paced_unpin.go`). Releasing
a pinned LSM/fentry link empties its hook's BPF trampoline, and an EL9/EL10
kernel then unregisters the ftrace direct call, which waits for an RCU-tasks
grace period (`ftrace_shutdown` → `synchronize_rcu_tasks`) under ftrace's
`direct_mutex`. One link costs one grace period, and the releases run one
after another. EL8's 4.18 kernel does no such wait: the same refresh takes
under 2 s there and 5 to 7 s on EL9. Removing all 28 pins at once queued 28
releases in kworkers, and the daemon's next `bpf_prog_load` waited behind
them in `bpf_trampoline_get`. Under load a grace period took 10 to 60 s:
- qualityweb (EL10) logged `task cfm blocked for more than 122 seconds`
  after the cfm upgrades of 2026-12-01 and 2026-12-18 (the refresh took
  5 min 35 s);
- titan (EL9, `kernel.hung_task_panic = 1`) panicked and rebooted after the
  upgrade of 2026-12-20.

So each pin is removed only once the previous link's program ID is gone
(the kernel has released it), which keeps at most one release waiting on
the kernel's locks. A release slower than 60 s stops the teardown: the
remaining pins stay (the old programs keep running, nothing drains them
meanwhile), and the daemon logs `refresh: the kernel has not released …;
paused`, then resumes 2 minutes later. The maps go, and the fresh load
starts, only once every link is released. `cfm lsm disable` (and so
`restart`) use the same pacing, print each release, and stop with
`Disable PAUSED` on a stalled one; running it again resumes.

### What survives daemon downtime

| State | Detection / enforce | Event collection |
|---|---|---|
| daemon running | works | live |
| daemon stopped or crashed | **still works** | events wait in the ringbuf, dropped when full |
| `cfm lsm disable` | stopped | n/a |
| reboot | restored by the daemon's auto-enable | from then on |

Event emission is best-effort and never changes a verdict: if
`bpf_ringbuf_reserve()` fails, monitor mode still allows and enforce mode
still denies. The ringbuf is 256 KiB, about 1 900 events at 124 bytes
each plus the record header.

### Pin layout on disk

```
/sys/fs/bpf/cfm/
├── maps/
│   ├── cfm_events               # shared ringbuf
│   ├── cfm_watched_uids         # watched uids
│   ├── cfm_watched_inodes       # FS-005 / FS-006 (fs, inode) keys
│   ├── cfm_watched_inode_gens   # i_generation per watched key (reused-inode guard)
│   ├── cfm_setuid_inodes        # CRED-002 allow_exe inodes
│   └── cfm_kernel_knob_inodes   # FS-008 knob inodes
└── links/                       # one per attached program; per policy:
    EXEC-001 cfm_memfd_exec     EXEC-003 cfm_revshell       EXEC-004 cfm_deleted_file_exec
    EXEC-005 cfm_interp_net_stdio                           EXEC-006 cfm_ephemeral_exec
    EXEC-007 cfm_exec007_{init,finit}                       EXEC-008 cfm_exec008_{kexec,kexec_file}
    FS-005   cfm_fs005_{setattr,create,unlink,link,rename,setxattr},
             cfm_fs005_mark_{exec,setuid,task_alloc}   (origin markers)
    FS-006   cfm_fs006          FS-007 cfm_fs007_{setattr,setxattr}           FS-008 cfm_fs008
    CRED-002 cfm_cred002        CRED-003 cfm_cred003
    BPF-001  cfm_bpf001         OBS-004  cfm_obs004         NET-002  cfm_net002
```

Pin names are the `pinFile*` constants in `loader.go`. Removing a link
file detaches that program once the last reference drops. Inspect with
`ls -la`, `bpftool prog show`, `bpftool link show`.

### Failure modes and what happens

| Condition | Behaviour |
|---|---|
| Any component-wide preflight FAIL | cfm-lsm does not load; the daemon runs normally and backs off before retrying. |
| Optional per-policy prerequisite missing | That policy is reported unavailable; the rest attach. |
| Verifier rejects a program | The whole object fails to load (`LoadAndAssign`), so no policy attaches. Check `cfm lsm status` after deploying changed BPF. |
| One policy's attach fails | That policy is marked failed; the others continue. |
| Ringbuf full | The kernel drops the event; there is no counter. The verdict is unaffected. |
| Rate cap hit | Excess log / notify lines are dropped and summarised. |

The principle, shared with kernsec: never break the host. An
unsupported or misconfigured cfm-lsm is a no-op with a clear log line,
never a crashed daemon.

## Selftest — proving each policy fires

`cfm lsm selftest` (`selftest.go`) makes every attached policy fire once,
on purpose, on a production node, and checks that the event came through
the whole chain: BPF program, ringbuf, the daemon's drain, `lsm.log`. A
detector that never fires looks exactly like one that is broken (a
verifier change, a hook a kernel stopped calling, a drain that stopped),
and D3a (`docs/challenge.md`) asks for proof that a signal emits before it
is judged. Enforce needs the same proof first, and so does retiring a
policy. The PoC harness under `tests/lsm-poc/` proves the threat models
on a scratch VM; the selftest is the production-safe counterpart.

**Every trigger changes nothing.** The helpers run as an unprivileged test
user (default `nobody`, `--user` to change), with no supplementary groups,
from a work directory under `/var/tmp` (or `/tmp`, `/dev/shm`: the first
one not mounted `noexec`) that the run deletes:

| Policy | Trigger |
|---|---|
| EXEC-001 | exec a copy of `true` from a memfd |
| EXEC-003 | exec `true` with fds 0-2 on a loopback TCP connection |
| EXEC-005 | exec `sh -c :` with stdin on a loopback TCP connection |
| EXEC-004 | exec a copy of `true` through an fd after unlinking it |
| EXEC-006 | exec a copy of `true` from the work directory |
| FS-005 | create a file in a work-dir directory watched for the run, **monitor-only** (an enforcing FS-005 refuses nothing) |
| FS-006 | read a work-dir file through an fd root opened, the file watched for the run |
| FS-007 | set the suid bit on a non-executable work-dir file |
| FS-008 | write a work-dir file watched as a kernel knob for the run (no real knob is written) |
| CRED-002 | start with ambient `CAP_SETUID`; one thread calls `setresuid(-1, 0, -1)`, then the helper exits |
| CRED-003 | N/A: only a kernel exploit installs creds without `task_fix_setuid` |
| EXEC-007 / EXEC-008 | `finit_module` / `kexec_file_load` on `/dev/null`, refused by the kernel |
| BPF-001 | `bpf(BPF_MAP_CREATE)` of a one-entry array (refused where unprivileged BPF is off) |
| OBS-004 | `PTRACE_ATTACH` to the helper's own `sleep` child |
| NET-002 | `socket(AF_INET, SOCK_RAW, ICMP)`, refused by the kernel |

The helpers rename their thread `cfm-selftest` (BPF-001 and FS-008 trust
the comm `cfm`). The temp files' inode keys go into `cfm_watched_inodes`
and `cfm_kernel_knob_inodes` for the run only. Root creates, stats and
opens everything it needs in the work directory while the directory is
still its own, and hands it to the test user only afterwards: `nobody` is
the web server's user on some hosts, and a symlink it planted must never
be followed by a root write, stat or open.

**Never mailed.** The daemon tells the selftest's events from the rest by
the process tree: the caller's tgid or its parent's tgid (read in the
kernel) is a pid named in a root-only marker the CLI writes to
`/run/cfm/lsm-selftest.json` (`selftest_marker.go`). Such an event is
logged as `[lsm] selftest nonce=… CFML-… (selftest: logged, never
notified)` and goes nowhere else: no mail, no alert log entry, no kmsg, no
rate bucket, no allowlist (an allowlist must not hide a selftest). The
drain announces that it knows this with `/run/cfm/lsm-selftest.ready`;
without it (the daemon is stopped, not draining, or older than the
selftest and would mail every test event) the CLI refuses to run. A
marker expires within 3 minutes; the 60 s inode-map re-sync keeps the
run's keys only while its marker is in force, so a selftest killed before
its cleanup leaves no stale key behind (the cleanup removes the marker
first, then the keys, then the files: a key never outlives its file).

**Reading the result.** `PASS` means the event reached `lsm.log`. `FAIL`
means the trigger ran and no event came within `--wait`: the policy is
attached but does not see the action (a kernel or BTF drift, a drain
problem); the run exits 1. `SKIP` names why a trigger cannot run here: the
policy is disabled or unavailable on this kernel, the test user is not in
`cfm_watched_uids` (for the watched-uid policies), or every candidate
work dir is `noexec` (EXEC-004 / EXEC-006). In enforce mode a trigger is
refused with `EPERM` and still passes: the event is what is tested.

An event counts for a trigger only when it comes from that helper's
process and carries the helper's renamed comm `cfm-selftest`. The helper
is the cfm binary, whose own start-up can trip a policy under the comm
`cfm` (on qualityweb every helper's start made a `BPF_MAP_CREATE` that
BPF-001 logged), and such an event must never pass a trigger that did not
fire.

OBS-004's trigger is a `PTRACE_ATTACH` to the helper's own child. Where
the kernel refuses the attach before the BPF hook (Yama `ptrace_scope=2`,
or CloudLinux's `kernel.user_ptrace=0`, which earth, mars, orion, rigel
and titan run), the helper reads the child's `/proc/<pid>/environ`
instead: a `PTRACE_MODE_READ` access that neither of them refuses. The
report's note says which one ran. Fleet-wide, the `selftest nonce=`
lines in `lsm.log` (`cfm_log_tail`) are the evidence D3a asks for.

## Coexistence

**Imunify360 Proactive Defense.** PD hooks the Zend VM and sees PHP
calls only. cfm-lsm sits one layer below. PD blocks the call that
launches a reverse shell or writes a payload; cfm-lsm sees the process
or exec if PD missed it or was not loaded into that SAPI.

**CageFS / LVE.** EXEC-001 / 003 and CRED-002 / 003 are orthogonal to
CageFS. FS-005 complements it: a caged user reaching a watched path means
caging was bypassed. LVE limits are untouched.

**KernelCare / Ksplice.** cfm-lsm does not constrain module loading
(EXEC-007 only reports), so live patching keeps working.

**Stacked LSMs.** Each LSM can deny and all must permit. SELinux /
AppArmor denials happen before cfm-lsm and are honoured (`ret != 0`
returns early). Yama runs before BPF on hosts where kernsec merged
`bpf` into `lsm=` (see OBS-004). Lockdown is recommended at `integrity`
but not required. Tomoyo and Smack are untested.

## Adding a new policy

One PR, shaped like the existing ones:

1. `PolicyID` constant and `AllPolicies()` entry in `policy.go`
   (`DefaultMode: ModeDisabled`). If it cannot enforce, add it to
   `isEnforceCapable`.
2. `CFM_LSM_POLICY_*` value in `bpf/common.bpf.h` and the matching
   mapping in `events.go` (`TestPolicyByID_BPFConstantsMatchGoConstants`).
   Values are stable; operators see them in logs.
3. The program in `cfmlsm.bpf.c`. Reuse the ringbuf, `cfm_event_fill_kin`
   and the existing maps before adding new ones.
4. Wire it in `loader.go` (`programsFor`, `pinLinkFiles`, a `pinFile*`
   constant). A tracepoint program also goes in `tracepointPolicies`
   (`perflink_probe.go`).
5. `make bpf`; both per-arch `cfmlsm_*_bpfel.{go,o}` must change.
6. A stanza in `configs/lsm.conf`. The `FormatConf` round-trip tests
   iterate `AllPolicies()`.
7. If the hook may be missing on some kernels, report it as a
   per-policy availability in preflight, not a component FAIL.
8. A PoC scenario in `tests/lsm-poc/scenarios/`, and a production-safe
   selftest row in `selftestScenarios` (`selftest.go`, the trigger in
   `selftest_helper.go`; `TestSelftestCoversEveryPolicy` fails without
   one, an explicit N/A included).
9. Budget a tuning pass: new LSM rules ship noisy (CLAUDE.md §6).

`probe`, `enable`, `disable` and the daemon's adopt path iterate
`AllPolicies()` and need no further change.

## Open questions

- **cgroup → vhost attribution under CloudLinux LVE.** LVE entities are
  not stock cgroups v2. No shipped policy is vhost-keyed; this matters
  only for a future policy that needs per-vhost attribution.

## References

- [`kernsec.md`](./kernsec.md) — kernel-surface reduction (sibling
  component).
- [`lsm-php-drop-detection.md`](./lsm-php-drop-detection.md) — the
  `CFML-FS-009` proposal (PHP file written under a docroot).
- [`roadmaps/php-runtime-defense.md`](./roadmaps/php-runtime-defense.md)
  — the PHP-VM layer above this one (CFM-managed Snuffleupagus).
- `internal/outbound/` — owner of outbound network policy.
- `tests/lsm-poc/` — PoC harness.
- Kernel: `Documentation/bpf/prog_lsm.rst`.
