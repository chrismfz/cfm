package core

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// JournalTailer implements LineSource by invoking `journalctl`.
// It fetches NEW entries since the last known timestamp (Position.TS).
// Position() reports the most-recent timestamp we observed.
type JournalTailer struct {
	Unit    string   // e.g. "sshd.service"
	Matches []string // optional journalctl match expressions

	mu      sync.Mutex
	cmd     *exec.Cmd
	stdout  io.ReadCloser
	reader  *bufio.Reader
	lastTS  int64
	startTS int64
	// lastUS is the last line's time in microseconds and atUS how many lines
	// were read at it: the next run asks for that second again and skips what
	// it has read. Asking from the next second on (all a saved position, in
	// seconds, allows) lost every line logged later in the same one, a login
	// next to a burst of failures among them.
	lastUS int64
	atUS   int
	skipUS int64 // this run: skip up to here
	skipN  int   // and this many lines at it
}

func NewJournalTailer(unit string) *JournalTailer {
	return &JournalTailer{Unit: unit}
}

func (j *JournalTailer) ApplyResume(inode, offset uint64, ts int64) {
	j.lastTS = ts
}

func (j *JournalTailer) setStartTS(ts int64) { j.startTS = ts }

func (j *JournalTailer) Open() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	args := []string{"-o", "short-unix", "--no-pager"}
	since := j.lastTS
	if j.startTS > 0 {
		since = j.startTS
	}
	// journalctl --since is inclusive; bump by +1s to avoid replaying the
	// last seen entry on the next tick.
	j.skipUS, j.skipN = 0, 0
	if j.startTS == 0 && j.lastUS > 0 && j.lastUS/1e6 == since {
		j.skipUS, j.skipN = j.lastUS, j.atUS
	} else if since > 0 {
		since++
	}
	if since <= 1 {
		args = append(args, "--since=now")
	} else {
		args = append(args, "--since=@"+strconv.FormatInt(since, 10))
	}
	if j.Unit != "" {
		args = append(args, "-u", j.Unit)
	}
	for _, m := range j.Matches {
		if m != "" {
			args = append(args, m)
		}
	}

	cmd := exec.Command("journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	j.cmd = cmd
	j.stdout = stdout
	j.reader = bufio.NewReaderSize(stdout, 256*1024)
	return nil
}

// Close is a between-tick no-op for JournalTailer.
// journalctl is a one-shot process that exits at EOF anyway; the real
// cleanup happens in Shutdown().
func (j *JournalTailer) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cleanupLocked(false)
}

// Shutdown terminates the journalctl process and releases resources.
func (j *JournalTailer) Shutdown() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cleanupLocked(true)
}

func (j *JournalTailer) cleanupLocked(kill bool) error {
	if j.stdout != nil {
		_ = j.stdout.Close()
		j.stdout = nil
	}
	var waitErr error
	if j.cmd != nil {
		if kill && j.cmd.Process != nil {
			_ = j.cmd.Process.Kill()
		}
		waitErr = j.cmd.Wait()
		j.cmd = nil
	}
	j.reader = nil
	return waitErr
}

func (j *JournalTailer) ReadNext(ctx context.Context) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.reader == nil {
		return "", io.EOF
	}

	for {
		line, us, err := j.next(ctx)
		if err != nil {
			return "", err
		}
		if us > 0 && j.skipUS > 0 {
			if us < j.skipUS {
				continue
			}
			if us == j.skipUS && j.skipN > 0 {
				j.skipN--
				continue
			}
		}
		if us > 0 {
			if us == j.lastUS {
				j.atUS++
			} else {
				j.lastUS, j.atUS = us, 1
			}
			if sec := us / 1e6; sec > j.lastTS {
				j.lastTS = sec
			}
		}
		return line, nil
	}
}

// LineTime is when the last line read was logged; zero when unknown.
func (j *JournalTailer) LineTime() time.Time {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.lastUS == 0 {
		return time.Time{}
	}
	return time.UnixMicro(j.lastUS)
}

// LineTime is the time of the line src read last, for a source whose lines
// carry none (the journal's); now for any other.
func LineTime(src LineSource, now time.Time) time.Time {
	if j, ok := src.(*JournalTailer); ok {
		if t := j.LineTime(); !t.IsZero() {
			return t
		}
	}
	return now
}

// next reads one line and its time in microseconds (0 when it has none).
func (j *JournalTailer) next(ctx context.Context) (string, int64, error) {
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func(r *bufio.Reader) {
		// readBoundedLine, not ReadString: ReadString accumulates an un-delimited
		// stream without bound (a crafted journald record could OOM us).
		line, err := readBoundedLine(r)
		ch <- res{line, err}
	}(j.reader)

	select {
	case <-ctx.Done():
		return "", 0, io.EOF
	case out := <-ch:
		if out.err != nil {
			// errOversizedLine (a never-terminated record past the drain cap) ends
			// this tick; the next tick respawns journalctl. Bounded to ~8 MB and
			// tick-paced — far better than the pre-fix unbounded accumulation.
			if out.err == io.EOF {
				return "", 0, io.EOF
			}
			return "", 0, out.err
		}
		line := strings.TrimRight(out.line, "\r\n")
		// Format: "<secs>.<usec> <rest>"
		var us int64
		if i := strings.IndexByte(line, ' '); i > 0 {
			secs, frac, _ := strings.Cut(line[:i], ".")
			if sec, err := strconv.ParseInt(secs, 10, 64); err == nil {
				us = sec * 1e6
				if f, err := strconv.ParseInt((frac + "000000")[:6], 10, 64); err == nil {
					us += f
				}
			}
			line = line[i+1:]
		}
		return line, us, nil
	}
}

func (j *JournalTailer) Position() (offset uint64, inode uint64, ts int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return 0, 0, j.lastTS
}

func (j *JournalTailer) String() string {
	since := "now"
	if j.startTS > 0 {
		since = "@" + strconv.FormatInt(j.startTS+1, 10)
	} else if j.lastTS > 0 {
		since = "@" + strconv.FormatInt(j.lastTS+1, 10)
	}
	filter := j.Unit
	if filter == "" && len(j.Matches) > 0 {
		filter = strings.Join(j.Matches, " ")
	}
	return fmt.Sprintf("journalctl --since=%s -o short-unix %s", since, filter)
}
