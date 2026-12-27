package visitors

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// LogPath is the client ledger (a var so the tests read one of their own). Its
// rotated files are LogPath-<date>[.gz] (configs/logrotate-cfm).
var LogPath = "/var/log/cfm/cfm.clients.log"

// ErrNoLog: no ledger on this node, or no line of any kind in the window.
var ErrNoLog = errors.New("no client ledger to read (off with CLIENT_LEDGER = 0 or ABUSE_SHADOW = 0, or no visit ended in the window)")

// maxLine is the longest line read whole (a ledger line is ~1 to 3 KB).
const maxLine = 256 << 10

// tsPrefix opens every ledger line; the RFC 3339 UTC time follows.
const tsPrefix = `{"ts":"`

const tsLen = len("2026-12-27T00:00:00Z")

// lineTS is a line's time without decoding it. Two of them compare as strings.
func lineTS(raw []byte) (string, bool) {
	if len(raw) < len(tsPrefix)+tsLen || string(raw[:len(tsPrefix)]) != tsPrefix {
		return "", false
	}
	ts := string(raw[len(tsPrefix) : len(tsPrefix)+tsLen])
	return ts, ts[tsLen-1] == 'Z'
}

// Run answers q from the ledger and its rotated files. ErrNoLog when the
// window holds no ledger line of any kind: a ledger that is off is never an
// answer of zero visits.
func Run(ctx context.Context, q Query) (Summary, error) {
	// logrotate copies the live log, truncates it, and compresses the copy a
	// rotation later. When any of that happened under the read, read again.
	for try := 0; ; try++ {
		z, err := NewSummarizer(q)
		if err != nil {
			return Summary{}, err
		}
		before, err := files(q.Since)
		if err != nil {
			return Summary{}, err
		}
		if len(before) == 0 {
			return Summary{}, ErrNoLog
		}
		var scanErr error
		for _, f := range before {
			if err := scanFile(ctx, f.path, z); err != nil {
				scanErr = fmt.Errorf("%s: %w", f.path, err)
				break
			}
		}
		if ctx.Err() != nil {
			return Summary{}, ctx.Err()
		}
		betweenReads()
		after, err := files(q.Since)
		if err != nil {
			return Summary{}, err
		}
		if sameFiles(before, after) {
			if scanErr != nil {
				return Summary{}, scanErr
			}
			if z.lines == 0 {
				return Summary{}, noLines(q.Since)
			}
			return z.Result(), nil
		}
		if try == 2 {
			return Summary{}, errors.New("the client ledger was rotated under every read: try again")
		}
	}
}

// betweenReads is where the tests rotate the log.
var betweenReads = func() {}

func noLines(since time.Time) error {
	wrote := "it is empty"
	if fi, err := os.Stat(LogPath); err == nil && fi.Size() > 0 {
		wrote = "last written " + fi.ModTime().UTC().Format(time.RFC3339)
	}
	return fmt.Errorf("%w: no line in it since %s (%s)", ErrNoLog, since.UTC().Format(time.RFC3339), wrote)
}

type logFile struct {
	path string
	size int64
}

// sameFiles: nothing was rotated, compressed or dropped in between. The live
// log, always the last one, may have grown.
func sameFiles(a, b []logFile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].path != b[i].path || b[i].size < a[i].size || (a[i].path != LogPath && b[i].size != a[i].size) {
			return false
		}
	}
	return true
}

// files is the ledger's files that can hold a line from since on, oldest
// first. Each line is in one of them: a .gz still being written is left out
// for the file it is made from, a copy of the live log for the live log until
// that is truncated.
func files(since time.Time) ([]logFile, error) {
	rotated, err := filepath.Glob(LogPath + "-*")
	if err != nil {
		return nil, err
	}
	sort.Strings(rotated)
	var out []logFile
	for _, p := range append(rotated, LogPath) {
		fi, err := os.Stat(p)
		if os.IsNotExist(err) { // rotated away meanwhile
			continue
		}
		if err != nil {
			return nil, err // unknown: never read as "no lines"
		}
		// a rotated file's time is its last line's or later
		if !fi.Mode().IsRegular() || (p != LogPath && fi.ModTime().Before(since)) {
			continue
		}
		if plain, gz := strings.CutSuffix(p, ".gz"); gz {
			if _, err := os.Stat(plain); err == nil {
				continue
			}
		} else if p != LogPath && sameStart(p, LogPath) {
			continue
		}
		out = append(out, logFile{p, fi.Size()})
	}
	return out, nil
}

// sameStart: both files begin with the same bytes, as many as the shorter of
// their first 4 KB has.
func sameStart(a, b string) bool {
	x, y := head(a), head(b)
	n := min(len(x), len(y))
	return n > 0 && bytes.Equal(x[:n], y[:n])
}

func head(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4<<10))
	return b
}

func scanFile(ctx context.Context, path string, z *Summarizer) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) { // compressed or dropped since files(): Run looks again
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	} else {
		at, err := seekSince(f, z.since)
		if err != nil {
			return err
		}
		if _, err := f.Seek(at, io.SeekStart); err != nil {
			return err
		}
	}
	br := bufio.NewReaderSize(r, maxLine)
	for n := 0; ; n++ {
		if n&1023 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := br.ReadSlice('\n')
		switch {
		case err == nil:
			z.Add(line)
		case errors.Is(err, bufio.ErrBufferFull): // no ledger line: skip to its end
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			z.lines++
			z.sum.Missed.LinesUndecoded++
			if err != nil && err != io.EOF {
				return err
			}
			if err == io.EOF {
				return nil
			}
		case err == io.EOF: // a last line without its end is still being written
			return nil
		default:
			return err
		}
	}
}

// seekSince is an offset at the start of a line at or before the first one
// written at since or later: the lines are in time order, so the older part of
// a 200 MB file is not read.
func seekSince(f *os.File, since string) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	lo, hi := int64(0), fi.Size() // lo is always the start of a line older than since, or 0
	for hi-lo > maxLine {
		mid := lo + (hi-lo)/2
		start, ts, ok, err := lineAfter(f, mid, hi)
		if err != nil {
			return 0, err
		}
		if ok && ts < since {
			lo = start
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// lineAfter finds the first dated line that starts after off and before end.
func lineAfter(f *os.File, off, end int64) (start int64, ts string, ok bool, err error) {
	br := bufio.NewReaderSize(io.NewSectionReader(f, off, end-off), 64<<10)
	for first := true; ; first = false {
		n := int64(0)
		line, err := br.ReadSlice('\n')
		n += int64(len(line))
		if !first {
			if ts, ok := lineTS(line); ok {
				return off, ts, true, nil
			}
		}
		for errors.Is(err, bufio.ErrBufferFull) {
			line, err = br.ReadSlice('\n')
			n += int64(len(line))
		}
		if err == io.EOF {
			return 0, "", false, nil
		}
		if err != nil {
			return 0, "", false, err
		}
		off += n
	}
}
