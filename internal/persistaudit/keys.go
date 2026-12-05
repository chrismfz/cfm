package persistaudit

// keys.go — the authorized_keys side of the scan: which files (sshd's own
// AuthorizedKeysFile, for every passwd home), read without following a
// symlink below the home, and each line parsed to its fingerprint.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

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

// placeholderHomes are passwd homes that mean "no home" (Debian and
// Ubuntu give nobody, _apt, messagebus… /nonexistent). Absent, they are not
// a missing home: listed, every such node would warn for ever. Present,
// they are read like any home.
var placeholderHomes = map[string]bool{"/nonexistent": true, "/dev/null": true, "/var/empty": true}

// loginUIDMin is the lowest uid of a hosting account (cPanel, DirectAdmin,
// EL's and Debian's UID_MIN 1000; 500 for accounts created on EL 6), the
// floor account_forensics uses too.
const loginUIDMin = 500

// loginAccount: root, or an account at or over the floor that is not
// nobody (65534) or the 16-bit -1.
func loginAccount(uid int) bool {
	return uid == 0 || (uid >= loginUIDMin && uid != 65534 && uid != 65535)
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
	missing := map[string]bool{}
	for _, a := range accts {
		_, herr := os.Stat(a.home)
		homeMissing := errors.Is(herr, os.ErrNotExist)
		for _, pat := range pats {
			p := expandKeysFile(pat, a)
			if _, under := underHome(p, a.home); under && homeMissing && placeholderHomes[a.home] {
				// A system account's "no home" (Debian's nobody, _apt…):
				// nothing to read, and nothing missing either.
				continue
			}
			if _, under := underHome(p, a.home); under && homeMissing {
				// Not "no keys": the home is not there to read.
				if !missing[a.home] {
					missing[a.home] = true
					snap.MissingHomes = append(snap.MissingHomes, a.home)
				}
				if loginAccount(a.uid) && !slices.Contains(snap.MissingAccountHomes, a.home) {
					snap.MissingAccountHomes = append(snap.MissingAccountHomes, a.home)
				}
				continue
			}
			if i, ok := seen[p]; ok {
				if i >= 0 {
					snap.SSHFiles[i].AlsoAccounts = append(snap.SSHFiles[i].AlsoAccounts, a.name)
					if a.uid == 0 {
						snap.SSHFiles[i].RootAccess = true
					}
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
// Below the account's home a symlink is resolved by the scan itself and
// only while it stays inside that home (resolveBeneath): a link that leaves
// it is recorded with its target and not read. A path outside the home is
// opened as root's own.
func readKeyFile(path string, a account) *KeyFile {
	kf := &KeyFile{Path: path, Account: a.name, UID: a.uid, RootAccess: a.uid == 0, Owner: -1, Keys: []Key{}}
	var f *os.File
	var links []string
	var err error
	if rel, ok := underHome(path, a.home); ok {
		f, links, err = resolveBeneath(a.home, rel)
	} else {
		f, err = safefs.OpenRegular(path)
		if err != nil {
			if t, lerr := os.Readlink(path); lerr == nil {
				links, err = []string{path + " -> " + t}, errEscapes
			}
		}
	}
	if len(links) > 0 {
		kf.Symlink = strings.Join(links, "; ")
	}
	if err != nil {
		if errors.Is(err, errEscapes) {
			return escapingKeyFile(kf, a)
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
	kf.Flags = fileFlags(kf.Mode, kf.Owner, a.uid, kf.Symlink != "", kf.Truncated)
	if hardlinked(f) {
		kf.Flags = append(kf.Flags, "hardlinked")
	}
	return kf
}

// escapingKeyFile records an authorized_keys path whose symlink leaves the
// account's home. Only a uid 0 account's is followed (its home is root's
// own: Proxmox links /root/.ssh/authorized_keys into /etc/pve/priv); any
// other account's is recorded with its target and left unread.
func escapingKeyFile(kf *KeyFile, a account) *KeyFile {
	if a.uid == 0 {
		f, err := os.OpenFile(kf.Path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // root's own link: follow it
		if err == nil {
			defer f.Close()
			if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
				fillStat(f, &kf.Mode, &kf.Owner, &kf.Size, &kf.MTime)
				readKeys(f, kf)
				kf.Flags = fileFlags(kf.Mode, kf.Owner, a.uid, true, kf.Truncated)
				if hardlinked(f) {
					kf.Flags = append(kf.Flags, "hardlinked")
				}
				return kf
			}
		}
	}
	kf.Unread = true
	kf.Flags = []string{"symlink", "symlink_not_read"}
	return kf
}

// errEscapes: a symlink on the path leads outside the account's home, or
// loops past maxSymlinkHops: the scan does not read through it.
var errEscapes = errors.New("symlink leaves the home")

const maxSymlinkHops = 8

// resolveBeneath resolves home/rel the way the kernel would for sshd, but
// never outside home: every symlink below home is read with readlink and
// its target walked again from home, at most maxSymlinkHops times. The
// file is then opened with O_NOFOLLOW at every component (openBeneathNoFollow),
// so a link swapped in after the resolution fails the open instead of
// redirecting it. links lists each symlink met ("path -> target").
func resolveBeneath(home, rel string) (*os.File, []string, error) {
	queue := strings.Split(rel, "/")
	var done, links []string
	hops := 0
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		switch p {
		case "", ".":
			continue
		case "..":
			if len(done) == 0 {
				return nil, links, errEscapes
			}
			done = done[:len(done)-1]
			continue
		}
		cur := filepath.Join(append([]string{home}, append(done, p)...)...)
		fi, err := os.Lstat(cur)
		if err != nil {
			return nil, links, err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			done = append(done, p)
			continue
		}
		t, err := os.Readlink(cur)
		if err != nil {
			return nil, links, err
		}
		links = append(links, cur+" -> "+t)
		if hops++; hops > maxSymlinkHops {
			return nil, links, errEscapes
		}
		if filepath.IsAbs(t) {
			r, ok := underHome(filepath.Clean(t), home)
			if !ok {
				return nil, links, errEscapes
			}
			done, queue = nil, append(strings.Split(r, "/"), queue...)
		} else {
			queue = append(strings.Split(t, "/"), queue...)
		}
	}
	if len(done) == 0 {
		return nil, links, fmt.Errorf("%s: resolves to the home itself", rel)
	}
	f, err := openBeneathNoFollow(home, strings.Join(done, "/"))
	return f, links, err
}

// hashMax bounds how much of a file is hashed (the content hash catches a
// change past the parse cap): far more than sshd or cron would ever be
// given in practice.
const hashMax = 64 << 20

// readCapped reads up to max bytes of f for parsing and hashes all of it
// (up to hashMax), so content hidden past the cap still changes the hash.
func readCapped(f *os.File, max int) (b []byte, truncated bool, sum string, err error) {
	h := sha256.New()
	buf := make([]byte, 0, 4096)
	chunk := make([]byte, 32<<10)
	total := 0
	r := io.LimitReader(f, hashMax)
	for {
		n, rerr := r.Read(chunk)
		if n > 0 {
			h.Write(chunk[:n])
			total += n
			if room := max - len(buf); room > 0 {
				buf = append(buf, chunk[:min(n, room)]...)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, false, "", rerr
		}
	}
	return buf, total > max, hex.EncodeToString(h.Sum(nil)), nil
}

func readKeys(f *os.File, kf *KeyFile) {
	b, truncated, sum, err := readCapped(f, maxKeyFileBytes)
	if err != nil {
		kf.Error = err.Error()
		return
	}
	kf.Truncated, kf.ContentHash = truncated, sum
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

// rootOwnerUID is the owner a key file may have besides its account: root.
// A var only so the tests, which cannot chown and run as any user (CI is
// uid 1001), name the runner's uid; production never changes it.
var rootOwnerUID = 0

func fileFlags(mode string, owner, uid int, symlink, truncated bool) []string {
	var fl []string
	if m, err := strconv.ParseUint(mode, 8, 32); err == nil && m&0o022 != 0 {
		fl = append(fl, "group_or_world_writable")
	}
	if owner >= 0 && owner != uid && owner != rootOwnerUID {
		fl = append(fl, "owner_mismatch")
	}
	if symlink {
		fl = append(fl, "symlink")
	}
	if truncated {
		fl = append(fl, "truncated")
	}
	return fl
}

// hardlinked: a key file with more than one name. What it holds may be
// another file's content (a root-owned file linked into a home), so its
// lines are a reason to look and an unparsable line's text is never logged.
func hardlinked(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().IsRegular() && st.Nlink > 1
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

// parseKeyLine parses one authorized_keys line: [options] type blob
// [comment]. A blank or comment line is not a key. The key is recognised by
// its blob (base64 of an SSH key whose own first field names its type), not
// by the type word, which sshd also accepts in short forms (ED25519, RSA).
func parseKeyLine(ln string) (Key, bool) {
	ln = strings.TrimSpace(ln)
	if ln == "" || strings.HasPrefix(ln, "#") {
		return Key{}, false
	}
	var k Key
	typ, raw, comment, ok := keyFields(ln)
	if !ok {
		f1, rest := splitField(ln)
		k.Options = clip(f1, maxOptionsLen)
		typ, raw, comment, ok = keyFields(rest)
	}
	if !ok {
		sum := sha256.Sum256([]byte(ln))
		k.Fingerprint = "line:" + hex.EncodeToString(sum[:8])
		k.Flags = append(k.Flags, "unparsable")
		// Still read a comment-looking last field: a known-bad comment must
		// not hide behind a line the parser does not understand.
		if fs := strings.Fields(ln); len(fs) >= 3 {
			k.Comment = clip(fs[len(fs)-1], maxCommentLen)
		}
		k.Flags = append(k.Flags, badCommentFlag(k.Comment)...)
		return k, true
	}
	k.Type = typ
	k.Comment = clip(strings.TrimSpace(comment), maxCommentLen)
	sum := sha256.Sum256(raw)
	k.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	k.Flags = append(k.Flags, badCommentFlag(k.Comment)...)
	if k.Options != "" && hasOption(k.Options, "command") {
		k.Flags = append(k.Flags, "forced_command")
	}
	return k, true
}

// keyFields reads "<type word> <blob> [comment]" and returns the blob's own
// key type when the blob decodes to an SSH public key.
func keyFields(s string) (typ string, raw []byte, comment string, ok bool) {
	_, rest := splitField(s)
	blob, comment := splitField(rest)
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || len(raw) < 4 {
		return "", nil, "", false
	}
	n := int(binary.BigEndian.Uint32(raw[:4]))
	if n <= 0 || n > 64 || 4+n > len(raw) {
		return "", nil, "", false
	}
	typ = string(raw[4 : 4+n])
	if !isKeyType(typ) {
		return "", nil, "", false
	}
	return typ, raw, comment, true
}

func badCommentFlag(comment string) []string {
	lc := strings.ToLower(comment)
	for _, bad := range knownBadComments {
		if strings.Contains(lc, bad) {
			return []string{"known_bad_comment"}
		}
	}
	return nil
}

func isKeyType(s string) bool {
	// An account writes the blob: only a printable ASCII type is a type.
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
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

// clip makes s valid UTF-8 and cuts it to at most n bytes on a rune
// boundary. Invalid bytes become U+FFFD one by one, as encoding/json writes
// them: a value read from disk then compares equal to the one stored in
// state.json, or every restart would report a latin-1 comment as modified.
func clip(s string, n int) string {
	s = validUTF8(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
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
