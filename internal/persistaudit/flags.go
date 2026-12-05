package persistaudit

// flags.go — the one list of the flags the audit writes, with how much each
// weighs. The cfm-admin page's FLAGS (audit-model.js) is pinned to it.

// Flag levels: what a flagged change is published as (events.go).
const (
	levelCritical = "critical"
	levelWarning  = "warning"
	levelInfo     = "info"
)

// detailFirstRead is the detail of a key or line "added" because its file
// was read for the first time (it could not be read before): it may have
// been there all along.
const detailFirstRead = "first read of this file"

// flagLevels is every flag a key, a cron line or a file can carry. An info
// flag is context (the page shows it); a warning or critical one makes an
// added or changed key or line an event (detection_history and the
// notifier). A flag missing here weighs as a warning.
var flagLevels = map[string]string{
	// keys
	"known_bad_comment": levelCritical,
	"unparsable":        levelWarning,
	"shared":            levelInfo,
	"forced_command":    levelInfo,
	// cron lines
	"suspicious": levelCritical,
	"reboot":     levelWarning,
	// files
	"group_or_world_writable": levelWarning,
	"owner_mismatch":          levelWarning,
	"symlink":                 levelInfo,
	"symlink_not_read":        levelWarning,
	"hardlinked":              levelWarning,
	"truncated":               levelWarning,
}

// fileFlagSet is the flags of a file (its keys or lines carry them too):
// capItems ranks a key or line by its OWN flags, not these.
var fileFlagSet = map[string]bool{
	"group_or_world_writable": true,
	"owner_mismatch":          true,
	"symlink":                 true,
	"symlink_not_read":        true,
	"hardlinked":              true,
	"truncated":               true,
}

func levelRank(l string) int {
	switch l {
	case levelCritical:
		return 3
	case levelWarning:
		return 2
	case levelInfo:
		return 1
	}
	return 0
}

// flagsLevel is the worst level among flags ("" for none).
func flagsLevel(flags []string) string {
	worst := ""
	for _, f := range flags {
		l, ok := flagLevels[f]
		if !ok {
			l = levelWarning
		}
		if levelRank(l) > levelRank(worst) {
			worst = l
		}
	}
	return worst
}

// FlagLevel is the worst level among flags: "critical", "warning", "info"
// or "" for none (an unknown flag weighs as a warning).
func FlagLevel(flags []string) string { return flagsLevel(flags) }
