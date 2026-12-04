package persistaudit

// keys.go — the authorized_keys side of the scan: which files (sshd's own
// AuthorizedKeysFile, for every passwd home), read without following a
// symlink below the home, and each line parsed to its fingerprint.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"cfm/internal/safefs"
)

const (
	maxKeyFileBytes = 256 << 10
	maxKeysPerFile  = 1000
	maxCommentLen   = 200
	maxOptionsLen   = 500
	// sharedMin: a key held by this many accounts is flagged "shared" (one
	// key planted across a node's accounts, or one admin's key: the page
	// shows which).
	sharedMin = 3
)

// passwdPath is where accounts and homes come from; a var so tests point it
// at a fixture.
var passwdPath = "/etc/passwd"

// defaultAuthorizedKeysFiles is OpenSSH's own default, used when `sshd -T`
// cannot be run.
var defaultAuthorizedKeysFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// knownBadComments are key comments public incident reports tie to a
// botnet: "mdrfckr" is the Outlaw / Dota cryptominer's planted key.
var knownBadComments = []string{"mdrfckr"}

type account struct {
	name string
	uid  int
	home string
}

func readAccounts(path string) ([]account, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []account
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		p := strings.Split(ln, ":")
		if len(p) < 7 || p[0] == "" || !strings.HasPrefix(p[5], "/") {
			continue
		}
		uid, err := strconv.Atoi(p[2])
		if err != nil {
			continue
		}
		out = append(out, account{name: p[0], uid: uid, home: filepath.Clean(p[5])})
	}
	return out, sc.Err()
}

// sshdAuthorizedKeysFiles asks sshd for its effective AuthorizedKeysFile
// (some nodes add or drop authorized_keys2). A var: tests stub it.
var sshdAuthorizedKeysFiles = func() ([]string, error) {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		bin = "/usr/sbin/sshd"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-T").Output()
	if err != nil {
		return nil, err
	}
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && strings.EqualFold(f[0], "authorizedkeysfile") {
			return f[1:], nil
		}
	}
	return nil, errors.New("sshd -T printed no authorizedkeysfile")
}

// expandKeysFile turns one AuthorizedKeysFile pattern into a path for an
// account: %h, %u, %U and %% expand, and a relative path is under the home.
func expandKeysFile(pat string, a account) string {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		if pat[i] != '%' || i+1 >= len(pat) {
			b.WriteByte(pat[i])
			continue
		}
		i++
		switch pat[i] {
		case 'h':
			b.WriteString(a.home)
		case 'u':
			b.WriteString(a.name)
		case 'U':
			b.WriteString(strconv.Itoa(a.uid))
		case '%':
			b.WriteByte('%')
		default:
			b.WriteByte('%')
			b.WriteByte(pat[i])
		}
	}
	p := b.String()
	if !strings.HasPrefix(p, "/") {
		p = filepath.Join(a.home, p)
	}
	return filepath.Clean(p)
}

func (s *scanner) scanKeys(snap *Snapshot) error {
	accts, err := readAccounts(s.passwd)
	if err != nil {
		return fmt.Errorf("read %s: %w", s.passwd, err)
	}
	pats, perr := s.keysFiles()
	snap.AuthorizedKeysFrom = "sshd -T"
	switch {
	case perr == nil && len(pats) > 0:
		s.knownPats = append([]string{}, pats...)
	case s.knownPats != nil:
		// A failed run (a timeout under load, sshd mid-upgrade) keeps the
		// last answer: switching to the default would report every file
		// only one of the two sets covers as removed, then added again.
		pats = s.knownPats
		snap.AuthorizedKeysFrom = "sshd -T (last answer)"
		snap.Errors = append(snap.Errors, fmt.Sprintf("sshd -T: %v (its last answer used)", perr))
	default:
		pats = defaultAuthorizedKeysFiles
		snap.AuthorizedKeysFrom = "default"
		if perr != nil {
			snap.Errors = append(snap.Errors, "sshd -T: "+perr.Error()+" (OpenSSH's default AuthorizedKeysFile used)")
		}
	}
	if len(pats) == 1 && strings.EqualFold(pats[0], "none") {
		pats = nil
	}
	snap.AuthorizedKeysFiles = append([]string{}, pats...)

	// One file can serve several accounts (system users sharing a home):
	// it is read once, under the first, and lists the others.
	seen := map[string]int{} // path -> index in snap.SSHFiles, -1 = absent
	for _, a := range accts {
		for _, pat := range pats {
			p := expandKeysFile(pat, a)
			if i, ok := seen[p]; ok {
				if i >= 0 {
					snap.SSHFiles[i].AlsoAccounts = append(snap.SSHFiles[i].AlsoAccounts, a.name)
				}
				continue
			}
			seen[p] = -1
			if kf := readKeyFile(p, a); kf != nil {
				seen[p] = len(snap.SSHFiles)
				snap.SSHFiles = append(snap.SSHFiles, *kf)
			}
		}
	}
	markShared(snap.SSHFiles)
	return nil
}

// readKeyFile reads one authorized_keys path; nil when it does not exist.
// Below the account's home no symlink is followed (the account owns those
// directories); a path outside the home is opened as root's own.
func readKeyFile(path string, a account) *KeyFile {
	kf := &KeyFile{Path: path, Account: a.name, UID: a.uid, Owner: -1, Keys: []Key{}}
	var f *os.File
	var err error
	if rel, ok := underHome(path, a.home); ok {
		f, err = openBeneathNoFollow(a.home, rel)
	} else {
		f, err = safefs.OpenRegular(path)
	}
	if err != nil {
		if target, ok := symlinkAt(path, a.home); ok {
			return symlinkKeyFile(kf, target, a)
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil
		}
		kf.Error = err.Error()
		return kf
	}
	defer f.Close()
	fillStat(f, &kf.Mode, &kf.Owner, &kf.Size, &kf.MTime)
	readKeys(f, kf)
	kf.Flags = fileFlags(kf.Mode, kf.Owner, a.uid, kf.Symlink != "")
	return kf
}

// symlinkKeyFile records a symlinked authorized_keys path. Only a uid 0
// account's link is followed (its home is root's own: Proxmox links
// /root/.ssh/authorized_keys into /etc/pve/priv); any other account's is
// recorded with its target and left unread.
func symlinkKeyFile(kf *KeyFile, target string, a account) *KeyFile {
	kf.Symlink = target
	if a.uid == 0 {
		f, err := os.Open(kf.Path) // root's own link: follow it
		if err == nil {
			defer f.Close()
			if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
				fillStat(f, &kf.Mode, &kf.Owner, &kf.Size, &kf.MTime)
				readKeys(f, kf)
				kf.Flags = fileFlags(kf.Mode, kf.Owner, a.uid, true)
				return kf
			}
		}
	}
	kf.Unread = true
	kf.Flags = []string{"symlink"}
	return kf
}

func readKeys(f *os.File, kf *KeyFile) {
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		kf.Error = err.Error()
		return
	}
	if len(b) > maxKeyFileBytes {
		b = b[:maxKeyFileBytes]
		kf.Truncated = true
	}
	for i, ln := range strings.Split(string(b), "\n") {
		if len(kf.Keys) >= maxKeysPerFile {
			kf.Truncated = true
			break
		}
		if k, ok := parseKeyLine(ln); ok {
			k.Line = i + 1
			kf.Keys = append(kf.Keys, k)
		}
	}
}

func fileFlags(mode string, owner, uid int, symlink bool) []string {
	var fl []string
	if m, err := strconv.ParseUint(mode, 8, 32); err == nil && m&0o022 != 0 {
		fl = append(fl, "group_or_world_writable")
	}
	if owner >= 0 && owner != uid && owner != 0 {
		fl = append(fl, "owner_mismatch")
	}
	if symlink {
		fl = append(fl, "symlink")
	}
	return fl
}

func fillStat(f *os.File, mode *string, owner *int, size *int64, mtime *time.Time) {
	fi, err := f.Stat()
	if err != nil {
		return
	}
	*mode = fmt.Sprintf("%04o", fi.Mode().Perm())
	*size = fi.Size()
	*mtime = fi.ModTime().UTC()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		*owner = int(st.Uid)
	}
}

func underHome(path, home string) (string, bool) {
	if home == "/" {
		return strings.TrimPrefix(path, "/"), path != "/"
	}
	if !strings.HasPrefix(path, home+"/") {
		return "", false
	}
	return path[len(home)+1:], true
}

// openBeneathNoFollow opens home/rel with O_NOFOLLOW at every component
// below home, so an account cannot point root's read elsewhere through a
// symlinked .ssh. home itself is followed (a root-owned path in passwd).
func openBeneathNoFollow(home, rel string) (*os.File, error) {
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("%s: unexpected path component %q", rel, p)
		}
	}
	dfd, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: home, Err: err}
	}
	for _, p := range parts[:len(parts)-1] {
		nfd, err := unix.Openat(dfd, p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(dfd)
		if err != nil {
			return nil, &os.PathError{Op: "openat", Path: p, Err: err}
		}
		dfd = nfd
	}
	last := parts[len(parts)-1]
	fd, err := unix.Openat(dfd, last, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	_ = unix.Close(dfd)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: last, Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(home, rel))
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s: not a regular file", f.Name())
	}
	return f, nil
}

// symlinkAt reports the first symlink on path at or below home (the file
// itself, or a directory such as .ssh), with its target.
func symlinkAt(path, home string) (string, bool) {
	rel, ok := underHome(path, home)
	if !ok {
		if t, err := os.Readlink(path); err == nil {
			return t, true
		}
		return "", false
	}
	cur := home
	for _, p := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, p)
		if t, err := os.Readlink(cur); err == nil {
			if cur != path {
				return cur + " -> " + t, true
			}
			return t, true
		}
	}
	return "", false
}

// parseKeyLine parses one authorized_keys line: [options] type blob
// [comment]. A blank or comment line is not a key.
func parseKeyLine(ln string) (Key, bool) {
	ln = strings.TrimSpace(ln)
	if ln == "" || strings.HasPrefix(ln, "#") {
		return Key{}, false
	}
	var k Key
	f, rest := splitField(ln)
	if !isKeyType(f) {
		k.Options = clip(f, maxOptionsLen)
		f, rest = splitField(rest)
	}
	blob, comment := splitField(rest)
	k.Comment = clip(strings.TrimSpace(comment), maxCommentLen)
	raw, err := base64.StdEncoding.DecodeString(blob)
	if !isKeyType(f) || err != nil || len(raw) == 0 {
		sum := sha256.Sum256([]byte(ln))
		k.Fingerprint = "line:" + hex.EncodeToString(sum[:8])
		k.Flags = append(k.Flags, "unparsable")
		return k, true
	}
	k.Type = f
	sum := sha256.Sum256(raw)
	k.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	lc := strings.ToLower(k.Comment)
	for _, bad := range knownBadComments {
		if strings.Contains(lc, bad) {
			k.Flags = append(k.Flags, "known_bad_comment")
			break
		}
	}
	if k.Options != "" && hasOption(k.Options, "command") {
		k.Flags = append(k.Flags, "forced_command")
	}
	return k, true
}

func isKeyType(s string) bool {
	for _, p := range []string{"ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasOption(opts, name string) bool {
	return strings.HasPrefix(strings.ToLower(opts), name+"=") || strings.Contains(strings.ToLower(opts), ","+name+"=")
}

// splitField cuts the first whitespace-separated field, keeping
// double-quoted runs (an option's value) whole.
func splitField(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	inQ := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && inQ && i+1 < len(s):
			i++
		case c == '"':
			inQ = !inQ
		case !inQ && (c == ' ' || c == '\t'):
			return s[:i], strings.TrimLeft(s[i:], " \t")
		}
	}
	return s, ""
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// markShared flags every key held by sharedMin or more accounts.
func markShared(files []KeyFile) {
	accts := map[string]map[string]bool{}
	for _, f := range files {
		for _, k := range f.Keys {
			if k.Type == "" {
				continue
			}
			if accts[k.Fingerprint] == nil {
				accts[k.Fingerprint] = map[string]bool{}
			}
			accts[k.Fingerprint][f.Account] = true
		}
	}
	for i := range files {
		for j := range files[i].Keys {
			k := &files[i].Keys[j]
			if n := len(accts[k.Fingerprint]); n >= sharedMin {
				k.SharedAccounts = n
				k.Flags = append(k.Flags, "shared")
			}
		}
	}
}

func sortKeyFiles(fs []KeyFile) {
	sort.Slice(fs, func(i, j int) bool { return fs[i].Path < fs[j].Path })
}
