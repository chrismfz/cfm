// Package procstart reads when a process started and which processes it
// spawned, from /proc, timezone-free.
//
// It exists so the two callers that need a process's start time read it
// the same way: the sslcollector's first-ready edge nudge (did the edge
// start before the daemon was ready?) and edge_health's reload check (did
// the edge's workers start before the Lua they should be running?). Both
// once had to avoid `systemctl show ActiveEnterTimestamp`, which silently
// failed to parse on named zones like EEST/MSK.
package procstart

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Root is the proc mount (a test seam).
var Root = "/proc"

// clkTck is the Linux clock-tick rate. _SC_CLK_TCK is 100 on every modern
// distro kernel build CFM supports; hard-coding avoids a cgo dependency.
const clkTck = 100

// statFields returns /proc/<pid>/stat from field 3 (state) on. The comm
// field (2) is wrapped in parens and may itself contain whitespace and
// parens, so the split starts after the LAST ')'.
func statFields(pid int) ([]string, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid %d", pid)
	}
	data, err := os.ReadFile(filepath.Join(Root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return nil, err
	}
	s := string(data)
	rp := strings.LastIndexByte(s, ')')
	if rp < 0 || rp+1 >= len(s) {
		return nil, fmt.Errorf("malformed /proc/%d/stat: no closing paren", pid)
	}
	return strings.Fields(s[rp+1:]), nil
}

// StartTime returns the wall-clock time at which pid was created: field 22
// of /proc/<pid>/stat (starttime, in clock ticks since boot) plus
// /proc/stat btime (boot time in unix seconds).
func StartTime(pid int) (time.Time, error) {
	fields, err := statFields(pid)
	if err != nil {
		return time.Time{}, err
	}
	// Field 22 in the man-page numbering is index 22-3 = 19 here.
	const starttimeIdx = 19
	if len(fields) <= starttimeIdx {
		return time.Time{}, fmt.Errorf("malformed /proc/%d/stat: only %d fields", pid, len(fields))
	}
	ticks, err := strconv.ParseUint(fields[starttimeIdx], 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse starttime: %w", err)
	}
	boot, err := bootTime()
	if err != nil {
		return time.Time{}, err
	}
	secs := ticks / clkTck
	nsRemainder := (ticks % clkTck) * (uint64(time.Second) / clkTck)
	return boot.Add(time.Duration(secs)*time.Second + time.Duration(nsRemainder)), nil
}

// Children returns the pids whose parent is pid (field 4 of their stat),
// scanning every process. A process that exits during the scan is skipped;
// an unreadable proc root is an error, never an empty answer.
func Children(pid int) ([]int, error) {
	entries, err := os.ReadDir(Root)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		child, err := strconv.Atoi(e.Name())
		if err != nil || child <= 0 {
			continue
		}
		fields, err := statFields(child)
		if err != nil || len(fields) < 2 {
			continue // exited meanwhile
		}
		if ppid, err := strconv.Atoi(fields[1]); err == nil && ppid == pid {
			out = append(out, child)
		}
	}
	return out, nil
}

var (
	bootMu     sync.Mutex
	bootRoot   string
	bootCached time.Time
)

// bootTime returns the instant the kernel booted, from /proc/stat btime
// (unix seconds). Cached per proc root: boot time never changes for a
// running kernel, and a failed read is retried next time.
func bootTime() (time.Time, error) {
	bootMu.Lock()
	defer bootMu.Unlock()
	if bootRoot == Root && !bootCached.IsZero() {
		return bootCached, nil
	}
	data, err := os.ReadFile(filepath.Join(Root, "stat"))
	if err != nil {
		return time.Time{}, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "btime ") {
			continue
		}
		sec, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("parse btime: %w", err)
		}
		bootRoot, bootCached = Root, time.Unix(sec, 0)
		return bootCached, nil
	}
	return time.Time{}, fmt.Errorf("btime not found in %s/stat", Root)
}
