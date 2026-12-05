package persistaudit

import (
	"sort"
	"time"
)

// scanner holds the paths one scan reads; newScanner takes the package
// defaults, tests build one on a fixture tree.
type scanner struct {
	passwd          string
	keysFiles       func() ([]string, error)
	cronSpoolDirs   []string
	cronSystemFiles []string
	cronSystemDirs  []string
	now             func() time.Time
	// knownPats is sshd's last AuthorizedKeysFile answer, used when a run
	// of `sshd -T` fails.
	knownPats []string
}

func newScanner() *scanner {
	return &scanner{
		passwd:          passwdPath,
		keysFiles:       sshdAuthorizedKeysFiles,
		cronSpoolDirs:   cronSpoolDirs,
		cronSystemFiles: cronSystemFiles,
		cronSystemDirs:  cronSystemDirs,
		now:             time.Now,
	}
}

// scan takes one inventory. It fails only when the account list cannot be
// read (then no key file is known, and nothing may be diffed).
func (s *scanner) scan() (*Snapshot, error) {
	snap := &Snapshot{ScannedAt: s.now().UTC(), SSHFiles: []KeyFile{}, CronFiles: []CronFile{}}
	if err := s.scanKeys(snap); err != nil {
		return nil, err
	}
	s.scanCron(snap)
	sortKeyFiles(snap.SSHFiles)
	sortCronFiles(snap.CronFiles)
	return snap, nil
}

func sortStrings(s []string) { sort.Strings(s) }

func sortCronFiles(fs []CronFile) {
	sort.Slice(fs, func(i, j int) bool { return fs[i].Path < fs[j].Path })
}
