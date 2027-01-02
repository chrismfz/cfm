package wpsweep

// store.go — the sweep's state on disk, 0600 in a 0700 directory (it names
// every site's administrators).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DefaultDir is where the state lives; a var so tests point it at a temp dir
// (CLAUDE.md §5: tests never touch CFM's live paths).
var DefaultDir = "/var/lib/cfm/wpsweep"

// SetDirForTest points the store at dir and returns the previous one.
func SetDirForTest(dir string) string {
	old := DefaultDir
	DefaultDir = dir
	return old
}

const stateFile = "state.json"

// errUnread: the state file is there and could not be read.
var errUnread = errors.New("the sweep's state could not be read")

// load returns nil for no state yet. One that cannot be parsed is moved
// aside: the next sweep is a new baseline, and says so.
func load(dir string) (*State, error) {
	p := filepath.Join(dir, stateFile)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnread, err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		if rerr := os.Rename(p, p+".bad"); rerr != nil {
			return nil, fmt.Errorf("%w: %s does not parse (%v), and was not moved aside: %v", errUnread, p, err, rerr)
		}
		return nil, fmt.Errorf("%s unreadable, moved to %s.bad: %w", p, p, err)
	}
	return &st, nil
}

func save(dir string, st *State) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+stateFile+".*")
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
	return os.Rename(tmp.Name(), filepath.Join(dir, stateFile))
}
