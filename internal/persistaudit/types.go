// Package persistaudit is the persistence audit: the SSH keys in every
// account's authorized_keys files and every crontab line on the node, kept
// as an inventory and diffed on every scan, so an added, changed or removed
// key or cron line is recorded with the window it happened in
// (docs/persistence-audit.md).
//
// The periodic scan is the source of truth: it cannot miss a change, only
// see it late (one interval). The first scan on a node is a baseline and
// records no change. A file that could not be read keeps its last-known
// content: an unreadable file never reads as "every key removed".
//
// Nothing here removes or changes a key or a cron line. The changes are
// served to the admin API and the CLI (`cfm audit`) and written to the
// daemon log; a flagged one (and a key added to a uid 0 account) is also a
// detection_history event and a notifier alert (events.go).
package persistaudit

import "time"

// Key is one line of an authorized_keys file.
type Key struct {
	Line int `json:"line"`
	// Type is the key type (ssh-ed25519, ssh-rsa, …); empty when the line
	// does not parse.
	Type string `json:"type,omitempty"`
	// Fingerprint is OpenSSH's SHA256:<base64> of the key blob, or
	// "line:<hash>" for a line that does not parse (its identity).
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	// Options is the leading option list (from=, command=, …), verbatim.
	Options string `json:"options,omitempty"`
	// SharedAccounts is the number of accounts on this node holding the
	// same key, when it is at least sharedMin (flag "shared").
	SharedAccounts int      `json:"shared_accounts,omitempty"`
	Flags          []string `json:"flags,omitempty"`
}

// KeyFile is one authorized_keys file that exists (or could not be read).
type KeyFile struct {
	Path    string `json:"path"`
	Account string `json:"account"`
	UID     int    `json:"uid"`
	// AlsoAccounts are other accounts whose home holds the same file (sshd
	// honours it for each of them).
	AlsoAccounts []string `json:"also_accounts,omitempty"`
	// RootAccess: a uid 0 account (UID, or one of AlsoAccounts) logs in
	// with the keys of this file.
	RootAccess bool      `json:"root_access,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	Owner      int       `json:"owner_uid"`
	Size       int64     `json:"size"`
	MTime      time.Time `json:"mtime,omitempty"`
	// Symlink is the link's target when the path is a symbolic link.
	Symlink string `json:"symlink,omitempty"`
	// Unread: the keys behind this path were not read (a symlink outside
	// root's own home is never followed); Keys is empty, not "no keys".
	Unread    bool `json:"unread,omitempty"`
	Truncated bool `json:"truncated,omitempty"`
	// ContentHash is the sha256 of the whole file: content past the parse
	// cap still changes it.
	ContentHash string   `json:"content_sha256,omitempty"`
	Error       string   `json:"error,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	Keys        []Key    `json:"keys"`
}

// CronEntry is one non-comment line of a crontab (environment lines
// included: a changed PATH or SHELL is a change).
type CronEntry struct {
	// Line is the line, clipped for display; Hash (of the whole line) is
	// its identity, so a change past the clip is still a change.
	Line  string   `json:"line"`
	Hash  string   `json:"hash"`
	Flags []string `json:"flags,omitempty"`
}

// CronFile is one crontab: a user's spool file, /etc/crontab or a file
// under /etc/cron.d.
type CronFile struct {
	Path string `json:"path"`
	// Account is the spool file's user, or "system" for /etc.
	Account     string      `json:"account"`
	Mode        string      `json:"mode,omitempty"`
	Owner       int         `json:"owner_uid"`
	Size        int64       `json:"size"`
	MTime       time.Time   `json:"mtime,omitempty"`
	Symlink     string      `json:"symlink,omitempty"`
	Unread      bool        `json:"unread,omitempty"`
	Truncated   bool        `json:"truncated,omitempty"`
	ContentHash string      `json:"content_sha256,omitempty"`
	Error       string      `json:"error,omitempty"`
	Flags       []string    `json:"flags,omitempty"`
	Entries     []CronEntry `json:"entries"`
}

// Snapshot is one scan of the node.
type Snapshot struct {
	ScannedAt time.Time `json:"scanned_at"`
	// AuthorizedKeysFiles is the sshd AuthorizedKeysFile setting the scan
	// used, and where it came from ("sshd -T" or "default").
	AuthorizedKeysFiles []string   `json:"authorized_keys_files"`
	AuthorizedKeysFrom  string     `json:"authorized_keys_from"`
	SSHFiles            []KeyFile  `json:"ssh_files"`
	CronFiles           []CronFile `json:"cron_files"`
	// UnreadDirs are directories the scan could not list: files under them
	// keep their last-known content.
	UnreadDirs []string `json:"unread_dirs,omitempty"`
	// MissingHomes are passwd homes that do not exist (an unmounted /home2,
	// an NFS flap, or a system account's /nonexistent): files under them
	// keep their last-known content, like an unread directory's.
	MissingHomes []string `json:"missing_homes,omitempty"`
	// MissingAccountHomes are those of MissingHomes that belong to a login
	// account (uid 0, or uid >= loginUIDMin): a system account whose home
	// was never created (lp's /var/spool/lpd) is not a gap worth a warning.
	MissingAccountHomes []string `json:"missing_account_homes,omitempty"`
	Errors              []string `json:"errors,omitempty"`
}

// Change subjects and actions.
const (
	SubjectSSHKey    = "ssh_key"
	SubjectSSHFile   = "ssh_file"
	SubjectCronEntry = "cron_entry"
	SubjectCronFile  = "cron_file"

	ActionAdded    = "added"
	ActionRemoved  = "removed"
	ActionModified = "modified"
)

// Change is one difference between two scans. It happened after Since (the
// previous scan) and no later than At (the scan that saw it).
type Change struct {
	At      time.Time `json:"at"`
	Since   time.Time `json:"since"`
	Action  string    `json:"action"`
	Subject string    `json:"subject"`
	Account string    `json:"account"`
	Path    string    `json:"path"`
	// FileMTime is the file's mtime as the scan that saw the change read
	// it: for an added line, usually the moment it was written.
	FileMTime   time.Time `json:"file_mtime,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	KeyType     string    `json:"key_type,omitempty"`
	Comment     string    `json:"comment,omitempty"`
	Options     string    `json:"options,omitempty"`
	Line        string    `json:"line,omitempty"`
	// LineHash is the cron line's identity (the hash of the whole line:
	// Line may be clipped).
	LineHash string   `json:"line_hash,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Flags    []string `json:"flags,omitempty"`
	// Severity is what the change was published as (critical, warning; ""
	// for not published: unflagged, info flags only, or a removal). Empty
	// on records from before it was kept.
	Severity string `json:"severity,omitempty"`
}
