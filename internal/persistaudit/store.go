package persistaudit

// store.go — the audit's state on disk: the last snapshot (what the next
// scan diffs against, across restarts) and the change log. Both 0600 in a
// 0700 directory: a cron line can carry a password (mysqldump -p…).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DefaultDir is where the audit keeps its state; a var so tests point it at
// a temp dir (CLAUDE.md §5: tests never touch CFM's live paths).
var DefaultDir = "/var/lib/cfm/persistaudit"

// SetDirForTest points the store at dir and returns the previous one.
func SetDirForTest(dir string) string {
	old := DefaultDir
	DefaultDir = dir
	return old
}

const (
	stateFile   = "state.json"
	changesFile = "changes.json"
	// maxChanges bounds the change log (oldest dropped). Measured fleet
	// volume: ~44 key and ~59 cron file changes a week on the busiest nodes.
	maxChanges = 5000
)

type stateDoc struct {
	Version    int       `json:"version"`
	BaselineAt time.Time `json:"baseline_at"`
	Snapshot   *Snapshot `json:"snapshot"`
}

type store struct{ dir string }

func (s store) load() (*stateDoc, []Change, error) {
	// The change log is read whatever the state file holds: a lost
	// snapshot means a new baseline, never a lost history.
	ch, cerr := s.loadChanges()
	var st stateDoc
	raw, err := os.ReadFile(filepath.Join(s.dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ch, cerr
	}
	if err == nil {
		if err = json.Unmarshal(raw, &st); err == nil && st.Snapshot == nil {
			err = errors.New("no snapshot")
		}
	}
	if err != nil {
		if cerr != nil {
			err = fmt.Errorf("%w; %v", err, cerr)
		}
		return nil, ch, err
	}
	return &st, ch, cerr
}

// loadChanges reads the change log. One that cannot be read or parsed is
// moved aside, never overwritten by the next change.
func (s store) loadChanges() ([]Change, error) {
	var ch []Change
	p := filepath.Join(s.dir, changesFile)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &ch)
	}
	if err != nil {
		if rerr := os.Rename(p, p+".bad"); rerr != nil {
			return nil, fmt.Errorf("change log %s unreadable (%v), and not moved aside: %v", p, err, rerr)
		}
		return nil, fmt.Errorf("change log %s unreadable, moved to %s.bad: %w", p, p, err)
	}
	return ch, nil
}

func (s store) saveState(st *stateDoc) error { return s.write(stateFile, st) }

func (s store) saveChanges(ch []Change) error { return s.write(changesFile, ch) }

func (s store) write(name string, v any) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, name))
}
