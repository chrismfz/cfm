//go:build linux

package lsm

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
)

// Map populator paths. Declared as vars so tests can redirect them
// to fixtures in t.TempDir().
var (
	passwdPath            = "/etc/passwd"
	cpanelUserDomainsTSV  = "/etc/userdomains"
	directAdminDomainsTSV = "/etc/virtual/domainowners"
	setuidWalkRoots       = []string{"/usr/bin", "/usr/sbin", "/usr/libexec", "/bin", "/sbin"}
)

// inodeKey mirrors struct cfm_inode_key in internal/lsm/bpf/common.bpf.h.
// Dev is syscall.Stat_t.Dev (the filesystem identity exposed by stat(2));
// Ino is syscall.Stat_t.Ino. Together they match the BPF-side
// stat-compatible super_block->s_dev encoding + inode->i_ino key.
type inodeKey struct {
	Dev uint64
	Ino uint64
}

// WebUserNames is the static set of system user names that are
// considered "web-class" — i.e. any uid we should watch for
// sensitive-file modification attempts. Extended at runtime with
// every uid managed by cPanel / DirectAdmin if those panels are
// detected, and optionally by the `watched_uid_fallback_min` conf
// knob (see populateWatchedUids).
//
// The list is conservative: an extra match (treating a non-web
// system user as watched) is a false positive on the FS-005 detector,
// not a false negative on a real attack — and even FPs are gated
// by also requiring a filesystem+inode match against the sensitive-paths set.
var WebUserNames = []string{
	// Static web daemon system users — same uid range across distros
	// (typically <100) so they NEVER get picked up by a uid-threshold
	// fallback. Must be enumerated by name here.
	"apache",
	"nginx",
	"www-data",
	"http",
	"httpd",
	"lighttpd",
	"caddy",
	"tomcat",
	"php",
	"lsphp",
	"proxy",

	// cPanel legacy / EA3 / pre-suexec hosts ran Apache children as
	// `nobody` (uid 99 on RHEL/CL, 65534 on Debian). Modern EA4 +
	// suexec puts each PHP worker under the account uid, but a
	// misconfigured or downgraded host can still have web workers
	// running plain `nobody`, and CGI scripts that bypass suexec
	// fall through to nobody too. Including it gates on the actual
	// uid running the code; the secondary detector filters (sensitive
	// inode for FS-005, deleted-file for EXEC-004, ephemeral path for
	// the proposed EXEC-006) keep FPs from NFS root-squash and
	// container fallbacks bounded.
	"nobody",
}

// WebUserNamePrefixes is the prefix-match set. CloudLinux's
// alt-php-* per-version PHP-FPM workers run as alt-php-N4 / alt-php-N5
// (one uid per minor version), and those uids need to be in the
// watched set without enumerating every version.
var WebUserNamePrefixes = []string{
	"alt-php-",
	"alt-php-fpm-",
}

const (
	// fs005WatchEnforceable marks stable core sensitive paths whose
	// current-uid matches may be denied when CFML-FS-005 is in enforce mode.
	fs005WatchEnforceable uint8 = 1
	// fs005WatchMonitorOnly marks host-persistence paths. They emit events but
	// are not denied by CFML-FS-005 even if the policy is otherwise enforcing.
	fs005WatchMonitorOnly uint8 = 2
)

// DefaultCoreSensitivePaths is the stable, narrow set of host-sensitive paths
// whose inodes the CFML-FS-005 detector watches for write-class operations.
// Current-uid matches on these paths may be denied when the operator opts into
// `mode = enforce`.
//
// Two categories of entry:
//   - file paths: the file's own inode is watched (matches inode_setattr,
//     inode_setxattr, inode_unlink on that specific file).
//   - directory paths: the directory's inode is watched (matches
//     inode_create / inode_link / inode_rename / inode_unlink against
//     files INSIDE the directory, since the BPF program checks
//     dentry->d_parent for create operations).
//
// Globs are NOT supported in the bpf path — entries are stat()ed as concrete
// paths at population time.
var DefaultCoreSensitivePaths = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/group",
	"/etc/gshadow",
	"/etc/sudoers",
}

// DefaultPersistencePaths extends CFML-FS-005 to monitor host-persistence
// locations commonly targeted after a web compromise. These entries are kept
// separate from DefaultCoreSensitivePaths because they are broader and more
// distro/panel-dependent; they default to monitor-only even when FS-005 is
// otherwise enforcing.
var DefaultPersistencePaths = []string{
	"/etc/systemd/system",
	"/etc/systemd/user",
	"/etc/cron.d",
	"/etc/cron.daily",
	"/etc/cron.hourly",
	"/etc/cron.weekly",
	"/etc/cron.monthly",
	"/etc/crontab",
	"/etc/cron.allow",
	"/etc/cron.deny",
	"/etc/at.allow",
	"/etc/at.deny",
	"/etc/sudoers.d",
	"/etc/pam.d",
	"/etc/ssh/sshd_config",
	"/etc/ssh/sshd_config.d",
	"/root/.ssh",
	"/root/.bashrc",
	"/root/.profile",
	// Dynamic-linker persistence. /etc/ld.so.preload is the classic
	// userland-rootkit injection point (libprocesshider, vlany, ...);
	// /etc/ld.so.conf{,.d/} let an attacker prepend a writable library
	// search path so future binaries load their replacement libc.
	"/etc/ld.so.preload",
	"/etc/ld.so.conf",
	"/etc/ld.so.conf.d",
	// Login/shell startup persistence. Anything dropped under
	// /etc/profile.d/ runs in every interactive login shell, and the
	// /etc/bash{,.}rc paths run for non-login shells. /etc/environment
	// is parsed by PAM and lets an attacker prepend PATH / LD_*
	// variables so root tools resolve to attacker-owned wrappers.
	"/etc/profile",
	"/etc/profile.d",
	"/etc/bashrc",
	"/etc/bash.bashrc",
	"/etc/environment",
	// Per-user crontab directory. /etc/cron.d/ above catches root-cron
	// drops that come in via the system stanza; /var/spool/cron/ catches
	// `crontab -e` writes that bypass /etc/cron.d entirely. Distro
	// path differs (RHEL uses /var/spool/cron/, Debian uses
	// /var/spool/cron/crontabs/) — both are listed because each can
	// be the active dir on different hosts.
	"/var/spool/cron",
	"/var/spool/cron/crontabs",
	// cPanel hook and include directories that can create durable panel-level
	// persistence or root-executed callbacks on cPanel/WHM hosts.
	"/usr/local/cpanel/scripts/postupcp",
	"/usr/local/cpanel/scripts/preupcp",
	"/usr/local/cpanel/hooks",
	"/var/cpanel/hooks",
	"/var/cpanel/perl5/lib",
	"/var/cpanel/easy/apache/profile/custom",
	// DirectAdmin custom hook directories. Missing paths are skipped silently on
	// non-DirectAdmin hosts.
	"/usr/local/directadmin/scripts/custom",
	"/usr/local/directadmin/data/templates/custom",
}

// DefaultSensitivePaths is retained for callers/tests that need the full
// shipped FS-005 watch baseline. New code should use DefaultCoreSensitivePaths
// and DefaultPersistencePaths separately so enforcement semantics stay clear.
var DefaultSensitivePaths = append(append([]string{}, DefaultCoreSensitivePaths...), DefaultPersistencePaths...)

// DefaultKernelKnobPaths is the set of /proc/sys and /sys nodes CFML-FS-008
// watches for writes. Each is a kernel-exploit completion / persistence pivot
// — writes go through file_permission and the BPF program suppresses callers
// whose comm is in the trusted-writer set (sysctl / systemd-sysctl / systemd
// / cfm). Paths absent on this kernel (CONFIG_MAGIC_SYSRQ=n, no
// CONFIG_BINFMT_MISC, ...) are skipped silently by the populator.
//
// Note: these paths are stat()'d as ordinary files; the daemon reads
// their procfs/sysfs inode and stores it in cfm_kernel_knob_inodes.
// procfs / sysfs inodes are stable for the kernel-boot's lifetime,
// which matches the daemon's adopt-on-start contract.
var DefaultKernelKnobPaths = []string{
	"/proc/sys/kernel/core_pattern",
	"/proc/sys/kernel/modprobe_path",
	"/proc/sys/kernel/hotplug",
	"/proc/sysrq-trigger",
	"/sys/kernel/uevent_helper",
	"/proc/sys/fs/binfmt_misc/register",
}

// PopulateMaps populates the cfm-lsm map state from the live host
// at adoption time. Called by the daemon's lifecycle.go after
// AdoptPinned succeeds. Errors are logged but never fatal — a
// partial population is far better than the daemon refusing to
// start.
//
// The four maps:
//   - cfm_watched_uids:        web-class user uids (from /etc/passwd +
//                              panel manifests)
//   - cfm_watched_inodes:      core sensitive keys plus monitor-only persistence keys
//   - cfm_setuid_inodes:       setuid-binary filesystem+inode keys (walks setuidWalkRoots)
//                              plus the operator-supplied allow_exe paths from conf for
//                              CFML-CRED-002.
//   - cfm_kernel_knob_inodes:  the small fixed set of sensitive /proc/sys and
//                              /sys nodes CFML-FS-008 watches for writes.
//
// conf may be nil; in that case the allow_exe merge is skipped and
// only the disk-walked suid binaries seed cfm_setuid_inodes.
func PopulateMaps(l *Loader, conf *Conf) (uidsAdded, inodesAdded, setuidAdded, knobsAdded int, err error) {
	opts := WatchedUidsOptions{FallbackMin: defaultWatchedUidFallbackMin}
	if conf != nil {
		opts.FallbackMin = conf.WatchedUidFallbackMin
		opts.ExcludeUsers = conf.ExcludeUsers
		opts.ExcludeUIDs = conf.ExcludeUIDs
		opts.ExcludeGIDs = conf.ExcludeGIDs
	}
	uidsAdded, err = populateWatchedUids(l.WatchedUidsMap(), opts)
	if err != nil {
		return uidsAdded, 0, 0, 0, fmt.Errorf("watched uids: %w", err)
	}
	// A failed put or delete on one watched key must not skip the setuid
	// and knob maps: the inode sync's error is reported at the end, after
	// the rest is populated (the put-only code before it never failed).
	var inodesErr error
	inodesAdded, inodesErr = populateWatchedInodes(l.WatchedInodesMap(), DefaultCoreSensitivePaths, DefaultPersistencePaths, conf.PersistencePathsFor(PolicySensitiveWrite))
	if inodesErr != nil {
		inodesErr = fmt.Errorf("watched inodes: %w", inodesErr)
	}
	setuidAdded, err = populateSetuidInodes(l.SetuidInodesMap(), setuidWalkRoots, conf.AllowExeFor(PolicyCredEscal))
	if err != nil {
		return uidsAdded, inodesAdded, setuidAdded, 0, errors.Join(inodesErr, fmt.Errorf("setuid inodes: %w", err))
	}
	knobsAdded, err = populateInodeSet(l.KernelKnobInodesMap(), DefaultKernelKnobPaths)
	if err != nil {
		return uidsAdded, inodesAdded, setuidAdded, knobsAdded, errors.Join(inodesErr, fmt.Errorf("kernel knob inodes: %w", err))
	}
	return uidsAdded, inodesAdded, setuidAdded, knobsAdded, inodesErr
}

// populateInodeSet stat()s each path and inserts its (dev, ino) into m.
// Missing paths are skipped silently — CFML-FS-008's watch list contains
// paths whose presence depends on kernel config (CONFIG_MAGIC_SYSRQ,
// CONFIG_BINFMT_MISC, ...). Map nil is treated as a "policy disabled"
// silent-skip so the populator stays single-pass.
func populateInodeSet(m *ebpf.Map, paths []string) (int, error) {
	if m == nil {
		return 0, nil
	}
	one := uint8(1)
	added := 0
	for _, p := range paths {
		key, ok := statInodeKey(p)
		if !ok {
			continue
		}
		if err := m.Put(key, &one); err != nil {
			return added, fmt.Errorf("insert %s: %w", p, err)
		}
		added++
	}
	return added, nil
}

// resolveWatchedUidFallback maps Conf.WatchedUidFallbackMin to the
// threshold + apply pair populateWatchedUids uses.
//
// Behaviour by input:
//   - cfg == 0:   skip the fallback entirely.
//   - cfg >  0:   apply with min=cfg.
//   - cfg <  0:   deprecated; treated as the shipped default (1000)
//                 with a one-time warning logged at adoption time
//                 (see populateWatchedUids). The historical "auto"
//                 panel-detect heuristic was removed because it
//                 silently skipped the uid-range sweep on panel
//                 hosts, leaving admin accounts unwatched.
func resolveWatchedUidFallback(cfg int) (threshold uint32, apply bool) {
	switch {
	case cfg < 0:
		// Deprecated -1 sentinel: behave as the explicit default.
		return 1000, true
	case cfg == 0:
		return 0, false
	default:
		return uint32(cfg), true
	}
}

// WatchedUidsOptions carries the conf-driven knobs that
// populateWatchedUids consumes alongside the BPF map. Kept as a
// struct so adding future filters (eg. exclude_shell) does not
// churn every call site.
type WatchedUidsOptions struct {
	FallbackMin   int
	ExcludeUsers  []string
	ExcludeUIDs   []uint32
	ExcludeGIDs   []uint32
}

// computeWatchedUids is the pure / testable core of populateWatchedUids.
// It reads /etc/passwd, applies the three additive layers and the
// exclude pass, and returns the resulting uid set without touching
// any BPF map. populateWatchedUids wraps this with the map write.
// Separated so tests can swap passwdPath at the package var and
// assert on the computed set directly.
func computeWatchedUids(opts WatchedUidsOptions) (map[uint32]struct{}, error) {
	// Read /etc/passwd ONCE into name→uid and uid→gid maps. Every
	// code path below consumes one or both — single pass keeps
	// hosts with 500+ accounts at O(passwd_lines), not O(passwd_lines * users).
	nameToUID, uidToGID, err := loadPasswdMaps()
	if err != nil {
		return nil, err
	}

	uids := map[uint32]struct{}{}

	// Layer 1: Static web-user-name match.
	for name, uid := range nameToUID {
		if isWebUserName(name) {
			uids[uid] = struct{}{}
		}
	}

	// Layer 2: Panel-managed accounts. Best-effort — missing manifest
	// files just mean no panel accounts to add.
	for _, uid := range panelDomainOwnersToUIDs(cpanelUserDomainsTSV, nameToUID) {
		uids[uid] = struct{}{}
	}
	for _, uid := range panelDomainOwnersToUIDs(directAdminDomainsTSV, nameToUID) {
		uids[uid] = struct{}{}
	}

	// Layer 3: uid-range fallback. Treats every uid >= threshold as
	// web-class. Disabled (apply=false) when opts.FallbackMin == 0.
	threshold, apply := resolveWatchedUidFallback(opts.FallbackMin)
	if apply {
		for _, uid := range nameToUID {
			if uid >= threshold {
				uids[uid] = struct{}{}
			}
		}
	}

	// Exclude pass: drop any uid covered by the operator's opt-out
	// list. Applied after the three additive layers so the operator
	// can express "watch broadly, except for these few" rather than
	// having to enumerate every uid they want watched.
	excludeUIDs := map[uint32]struct{}{}
	for _, u := range opts.ExcludeUIDs {
		excludeUIDs[u] = struct{}{}
	}
	for _, name := range opts.ExcludeUsers {
		if uid, ok := nameToUID[name]; ok {
			excludeUIDs[uid] = struct{}{}
		}
		// Names that don't resolve are skipped silently — operators
		// commonly carry a single lsm.conf across heterogeneous hosts
		// where not every admin account exists everywhere.
	}
	if len(opts.ExcludeGIDs) > 0 {
		excludedGid := map[uint32]struct{}{}
		for _, g := range opts.ExcludeGIDs {
			excludedGid[g] = struct{}{}
		}
		for uid, gid := range uidToGID {
			if _, hit := excludedGid[gid]; hit {
				excludeUIDs[uid] = struct{}{}
			}
		}
	}
	for u := range excludeUIDs {
		delete(uids, u)
	}

	return uids, nil
}

// populateWatchedUids computes the watched-uid set (via
// computeWatchedUids) and writes uid → 1 to the supplied BPF map.
// Returns the count of uids successfully written. See computeWatchedUids
// for the layer / exclude semantics.
//
// CAVEAT on exclude semantics: excludes apply to uids from ANY of
// the three layers, including Layer 1's static WebUserNames.
// `exclude_user = apache` or an `exclude_gid` that catches apache's
// primary gid WILL drop apache from the watched set, defeating
// Layer 1's contribution. Treated as an explicit operator decision
// — "operator told us they don't want this uid watched." The
// FormatConf-rendered comments and docs/cfm-lsm.md flag this.
//
// ExcludeGIDs matches /etc/passwd PRIMARY gid only. Supplementary
// groups (/etc/group) are NOT consulted — `exclude_gid = 10` will
// NOT exclude every user listed in /etc/group's wheel entry, only
// those whose /etc/passwd column 4 is 10.
func populateWatchedUids(m *ebpf.Map, opts WatchedUidsOptions) (int, error) {
	if m == nil {
		return 0, fmt.Errorf("nil map")
	}
	uids, err := computeWatchedUids(opts)
	if err != nil {
		return 0, err
	}

	one := uint8(1)
	count := 0
	for uid := range uids {
		key := uid
		if err := m.Put(key, one); err != nil {
			// Best-effort: keep going on per-uid failures (e.g. a
			// transient EBUSY on map mutation). The map remains a
			// useful partial subset.
			continue
		}
		count++
	}
	return count, nil
}

// loadPasswdMaps reads /etc/passwd once and returns both name→uid and
// uid→gid for every parseable line. The uid→gid view is consumed by
// the exclude_gid filter in populateWatchedUids; callers that only
// need name→uid can ignore the second return value.
//
// The (name, uid) fields are at /etc/passwd columns 0 and 2; gid is
// at column 3. We split with SplitN limit 5 so a malformed GECOS
// field can't truncate the parse.
func loadPasswdMaps() (nameToUID map[string]uint32, uidToGID map[uint32]uint32, err error) {
	nameToUID = map[string]uint32{}
	uidToGID = map[uint32]uint32{}
	f, err := os.Open(passwdPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", passwdPath, err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 5)
		if len(fields) < 4 {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		nameToUID[fields[0]] = uint32(uid)
		if gid, err := strconv.ParseUint(fields[3], 10, 32); err == nil {
			uidToGID[uint32(uid)] = uint32(gid)
		}
	}
	if err := scanner.Err(); err != nil {
		return nameToUID, uidToGID, fmt.Errorf("scan %s: %w", passwdPath, err)
	}
	return nameToUID, uidToGID, nil
}

// isWebUserName matches static names and known web-user prefixes
// (alt-php-N for CloudLinux alt-php).
func isWebUserName(name string) bool {
	for _, n := range WebUserNames {
		if name == n {
			return true
		}
	}
	for _, pfx := range WebUserNamePrefixes {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

// panelDomainOwnersToUIDs reads a panel manifest (cPanel
// /etc/userdomains or DirectAdmin /etc/virtual/domainowners — both
// use `domain.com: username` per line) and resolves usernames to
// uids via the supplied passwd map. Returns nil on any IO error
// (best-effort: missing manifest = no panel accounts).
//
// The passwd map is shared with the caller so we do not re-read
// /etc/passwd per manifest file. Was O(panel_accounts * passwd_lines)
// before this refactor; now O(panel_accounts + passwd_lines).
func panelDomainOwnersToUIDs(path string, nameToUID map[string]uint32) []uint32 {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	users := map[string]struct{}{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		idx := strings.LastIndex(line, ":")
		if idx < 0 {
			continue
		}
		username := strings.TrimSpace(line[idx+1:])
		if username == "" {
			continue
		}
		users[username] = struct{}{}
	}

	uids := []uint32{}
	for username := range users {
		if uid, ok := nameToUID[username]; ok {
			uids = append(uids, uid)
		}
	}
	return uids
}

// populateWatchedInodes makes the map hold exactly the keys the configured
// paths resolve to now (syncWatchedInodes): it puts each one, with a value
// recording whether a match may be enforced (stable core path) or must stay
// monitor-only (persistence / operator additions), and deletes any key left
// from an earlier population (a pinned map adopted across a restart keeps
// the keys of files replaced since). Missing paths are skipped — panel
// directories are absent on most hosts. Returns the number of keys the map
// written for the paths (a key whose put failed is not counted; the error
// says why). The daemon then re-runs the same sync on a ticker
// (watched_inodes_sync.go).
func populateWatchedInodes(m *ebpf.Map, corePaths, persistencePaths, extraPersistencePaths []string) (int, error) {
	if m == nil {
		return 0, fmt.Errorf("nil map")
	}
	want := desiredWatchedInodes(statInodeKey, corePaths, persistencePaths, extraPersistencePaths)
	res, err := syncWatchedInodes(ebpfInodeKeyStore{m: m}, want)
	return res.written, err
}

// statInodeKey returns the kernel-visible filesystem identity and inode
// number for path. Used to populate maps whose keys match what BPF
// programs read via BPF_CORE_READ(inode, i_sb)->s_dev and
// BPF_CORE_READ(inode, i_ino). Returns (inodeKey{}, false) on stat
// failure.
func statInodeKey(path string) (inodeKey, bool) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return inodeKey{}, false
	}
	return inodeKey{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}, true
}

// populateSetuidInodes walks every directory in `roots`, finds files
// with the setuid bit set, and writes their filesystem+inode keys to
// the BPF map. Used by CFML-CRED-002 as a whitelist: a uid→0 transition
// in a process whose mm->exe_file is in this map is treated as
// legitimate.
//
// allowExe is the operator-supplied list of additional executable
// paths to whitelist (e.g. /usr/local/directadmin/directadmin). These
// are not required to have the suid bit on disk — that's the whole
// point of the list. Each path is stat()d once; entries that fail to
// resolve are silently skipped (logged by the caller via the count
// delta).
//
// Walk is bounded: roots are short, walks stay on a single
// filesystem (no symlinked traversal into sibling mounts), and
// per-entry stat is cheap.
func populateSetuidInodes(m *ebpf.Map, roots []string, allowExe []string) (int, error) {
	if m == nil {
		return 0, fmt.Errorf("nil map")
	}
	one := uint8(1)
	count := 0

	for _, root := range roots {
		if _, err := os.Stat(root); err != nil {
			// Root doesn't exist (e.g. /usr/libexec on some distros).
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// Permission denied on a subdir — skip without
				// failing the whole walk.
				return nil //nolint:nilerr
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if info.Mode()&os.ModeSetuid == 0 {
				return nil
			}
			key, ok := statInodeKey(path)
			if !ok {
				return nil
			}
			if perr := m.Put(key, one); perr == nil {
				count++
			}
			return nil
		})
		if err != nil {
			return count, fmt.Errorf("walk %s: %w", root, err)
		}
	}

	// Operator-supplied allowlist. Same map, same key shape; the BPF
	// program does not distinguish suid-walked entries from explicit
	// allowlist entries. Missing paths are not an error: panels move
	// between releases and a stale lsm.conf entry should not block
	// daemon start.
	for _, p := range allowExe {
		key, ok := statInodeKey(p)
		if !ok {
			continue
		}
		if perr := m.Put(key, one); perr == nil {
			count++
		}
	}
	return count, nil
}
