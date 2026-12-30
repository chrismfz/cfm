package webdetector

// A text file of policies for cfm-edge, written when its content changes: the Site Cache's
// (edge_cache.go) and the WAF's excludes (edge_excludes.go). Its first line is
// `<magic> <content number> <written, Unix seconds> <SHA-256 of "<number> <written>\n" and the rest>`.
//
// A write that fails (a full disk) goes to a second file in /run, as the edge tables do. "Written" goes
// up with every write, for the edge takes the newer of the two.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

type edgePolicyKind struct {
	magic string
	spare string // "": nowhere
	tag   string // of its log lines
	what  string // what it holds, for them
	// renew: written again after this long without a change, so a reader can tell that
	// the daemon is there. 0: not.
	renew time.Duration
}

// edgePolicyState is a file as this process last left it, for all bridges.
type edgePolicyState struct {
	mu      sync.Mutex
	path    string
	rows    []byte // nil: none, or not usable
	seq     uint64
	written int64
	spare   bool        // the last write went to the spare
	is      os.FileInfo // the file in its place, as this process left it
	failed  string      // the last error logged
	changed time.Time   // when this process last wrote other rows than before
}

func edgePolicyEncode(magic string, seq uint64, written int64, rows []byte) []byte {
	about := fmt.Sprintf("%d %d", seq, written)
	sum := sha256.Sum256(append([]byte(about+"\n"), rows...))
	return append(fmt.Appendf(nil, "%s %s %x\n", magic, about, sum), rows...)
}

// edgePolicyDecode is the file's rows, if it is whole.
func edgePolicyDecode(magic string, file []byte) (seq uint64, written int64, rows []byte, err error) {
	first, rows, ok := bytes.Cut(file, []byte("\n"))
	f := strings.Fields(string(first))
	if !ok || len(f) != 4 || f[0] != magic {
		return 0, 0, nil, errors.New("not a file of its kind")
	}
	seq, err = strconv.ParseUint(f[1], 10, 64)
	if err == nil {
		written, err = strconv.ParseInt(f[2], 10, 64)
	}
	if err == nil && !bytes.Equal(edgePolicyEncode(magic, seq, written, rows), file) {
		err = errors.New("damaged: the checksum does not match")
	}
	return seq, written, rows, err
}

// newest: the content number of the file cfm-edge should have, and when it was written.
func (k edgePolicyKind) newest(path string) (seq uint64, written int64, err error) {
	for _, p := range []string{path, k.spare} {
		file, ferr := os.ReadFile(p)
		var s uint64
		var w int64
		if ferr == nil {
			s, w, _, ferr = edgePolicyDecode(k.magic, file)
		}
		if ferr == nil && w > written {
			seq, written = s, w
		} else if err == nil {
			err = ferr
		}
	}
	if written > 0 {
		err = nil
	}
	return seq, written, err
}

// write writes the file if its rows changed, it is gone or it is to be renewed; false: it could not.
// list gives the rows; nil: they are not known now, and what is there stays.
func (s *edgePolicyState) write(ctx context.Context, k edgePolicyKind, path string, now time.Time, list func() []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return false // a successor writes now
	}
	if s.path != path {
		s.path, s.rows, s.seq, s.written, s.is = path, nil, 0, 0, nil
		for _, p := range []string{path, k.spare} { // go on from the newer one's numbers
			old, err := os.ReadFile(p)
			if p == "" || err != nil {
				continue
			}
			if p == path {
				s.is, _ = os.Stat(path)
			}
			seq, written, rows, err := edgePolicyDecode(k.magic, old)
			if err != nil {
				logging.Logf("%s %s: %v; made anew", k.tag, p, err)
			} else if written > s.written {
				s.seq, s.written, s.rows, s.spare = seq, written, rows, p != path
			}
		}
	}
	rows := list()
	if rows == nil {
		return true
	}
	// one put back from a backup is as good as none: it may undo a change
	is, err := os.Stat(path)
	same := err == nil && s.is != nil && os.SameFile(is, s.is) && is.Size() == s.is.Size() && is.ModTime().Equal(s.is.ModTime())
	// one from a clock that was ahead: its time goes back with the clock, or it would not be renewed until then
	ahead := k.renew > 0 && !s.spare && s.written > now.Unix()+60
	due := ahead || k.renew > 0 && now.Unix()-s.written >= int64(k.renew/time.Second)
	if same && !s.spare && !due && bytes.Equal(rows, s.rows) {
		return true
	}
	seq := s.seq
	if !bytes.Equal(rows, s.rows) {
		seq++
	}
	written := max(now.Unix(), s.written+1)
	if ahead {
		written = now.Unix()
	}
	if seq != s.seq {
		s.changed = now
	}
	file := edgePolicyEncode(k.magic, seq, written, rows)
	if err := installEdgeTables(path, file); err != nil {
		if why := errCause(err); s.failed != why {
			s.failed = why
			logging.Logf("%s cannot write %s for cfm-edge: %v; writing %s until it can", k.tag, k.what, err, cmp.Or(k.spare, "nothing"))
		}
		if k.spare != "" && (due || !(s.spare && bytes.Equal(rows, s.rows))) && installEdgeTables(k.spare, file) == nil {
			s.seq, s.written, s.rows, s.spare = seq, written, rows, true
		}
		return false
	}
	if s.spare {
		_ = os.Remove(k.spare)
	}
	if s.failed != "" {
		s.failed = ""
		logging.Logf("%s %s for cfm-edge are written again", k.tag, k.what)
	}
	s.seq, s.written, s.rows, s.spare = seq, written, rows, false
	s.is, _ = os.Stat(path)
	return true
}
