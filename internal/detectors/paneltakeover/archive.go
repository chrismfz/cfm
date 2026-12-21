package paneltakeover

// archive.go — cPanel's monthly access_log archives
// (/usr/local/cpanel/logs/archive/access_log-MM-YYYY.gz, cpanellogd). The
// first run reads those of the last HISTORY_DAYS, oldest first, to build
// each account's history: a rarely used account (the 2026-12-21 one logged
// in on 2 days in 90, 9 in a year) has no history in the live log alone.

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"cfm/internal/logging"
)

var reArchive = regexp.MustCompile(`^access_log-\d{2}-\d{4}\.gz$`)

// archivesWithin lists the archives modified within days, oldest first (an
// archive is written when its month's log is rotated out, so its mtime is
// its last line's).
func archivesWithin(dir string, now time.Time, days int) []string {
	if dir == "" {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type arc struct {
		path string
		mod  time.Time
	}
	var out []arc
	cut := now.AddDate(0, 0, -days)
	for _, e := range ents {
		if !e.Type().IsRegular() || !reArchive.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil || fi.ModTime().Before(cut) {
			continue
		}
		out = append(out, arc{filepath.Join(dir, e.Name()), fi.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mod.Before(out[j].mod) })
	paths := make([]string, len(out))
	for i, a := range out {
		paths[i] = a.path
	}
	return paths
}

// archiveReader reads one archive across runs.
type archiveReader struct {
	path string
	f    *os.File
	zr   *gzip.Reader
	br   *bufio.Reader
}

func openArchive(path string) (*archiveReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &archiveReader{path: path, f: f, zr: zr, br: bufio.NewReaderSize(zr, 256*1024)}, nil
}

func (a *archiveReader) close() {
	a.zr.Close()
	a.f.Close()
}

// maxArchiveLine: a longer line is skipped (a panel request line is far
// shorter; a corrupt archive must not grow memory).
const maxArchiveLine = 64 * 1024

// readArchive feeds up to max lines of the current archive to the engine
// (learn only: every line predates the judging) and moves to the next one
// at its end. An archive that cannot be read is skipped with a log line.
func (d *Detector) readArchive(ctx context.Context, max int) {
	if d.arch == nil {
		a, err := openArchive(d.archives[0])
		if err != nil {
			logging.Logf("[panel_takeover] archive %s: %v; skipped", d.archives[0], err)
			d.archives = d.archives[1:]
			return
		}
		d.arch = a
	}
	for n := 0; n < max && ctx.Err() == nil; n++ {
		line, err := d.arch.br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			for err == bufio.ErrBufferFull {
				_, err = d.arch.br.ReadSlice('\n')
			}
			continue
		}
		if len(line) > 0 && len(line) <= maxArchiveLine {
			d.eng.OnAccessLine(string(line[:len(line)-trailingNewline(line)]))
		}
		if err != nil {
			if err != io.EOF {
				logging.Logf("[panel_takeover] archive %s: %v; the rest is skipped", d.arch.path, err)
			}
			d.arch.close()
			d.arch = nil
			d.archives = d.archives[1:]
			return
		}
	}
}

func trailingNewline(b []byte) int {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		return 1
	}
	return 0
}
