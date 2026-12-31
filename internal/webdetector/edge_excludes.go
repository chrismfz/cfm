package webdetector

// The WAF's excludes as cfm-edge reads them itself (cfm-edge NATIVE-WAF-EXCLUDES.md, which says the
// format; its reader is modules/cfm_waf/src/excludes.rs). The entries are excludeStore.List's.
//
// cfm-edge decides by it. (An edge that was not reloaded since 2026-12-31 still runs the Lua that decides by the list
// it asks the bridge for, /nginx/waf/excludes, and compares.) The file is renewed every minute; a list that the daemon cannot read is not written at all.

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

const (
	edgeExcludesFile  = "waf-excludes.policy"
	edgeExcludesMagic = "CFMEXCL1"
	// edgeExcludesMaxBytes: what does not fit is left out. cfm-edge refuses a file over its max=, 2 MB.
	edgeExcludesMaxBytes = 1 << 20
)

// edgeExcludesSpare: "" in the tests, nowhere.
var edgeExcludesSpare = "/run/cfm/" + edgeExcludesFile

var edgeExcludes edgeExcludesState

// edgeExcludesState is the file, and the list it was last made of (under the file's lock).
type edgeExcludesState struct {
	edgePolicyState
	version uint64 // the list's (excludeStore.Version)
	made    []byte
	left    []string // the entries left out
}

// edgeExcludesSaved is when the last try was to save what is not saved (Unix seconds).
var edgeExcludesSaved atomic.Int64

func edgeExcludesKind() edgePolicyKind {
	return edgePolicyKind{magic: edgeExcludesMagic, spare: edgeExcludesSpare, tag: "[exclude]", what: "the WAF excludes", renew: time.Minute}
}

// EdgeWAFExcludes is what the daemon wrote for cfm-edge.
type EdgeWAFExcludes struct {
	Seq     uint64 `json:"seq"`     // the content number of the file cfm-edge should have
	Written int64  `json:"written"` // Unix seconds
	Changed int64  `json:"changed"` // when this daemon last changed it; 0: not since it began
	// Left: entries that are not in it, so they will not count.
	Left int `json:"left_out"`
}

// EdgeWAFExcludesFile reads the file.
func EdgeWAFExcludesFile() (f EdgeWAFExcludes, err error) {
	f.Seq, f.Written, err = edgeExcludesKind().newest(defaultStatePath(edgeExcludesFile))
	edgeExcludes.mu.Lock()
	defer edgeExcludes.mu.Unlock()
	f.Left = len(edgeExcludes.left)
	if !edgeExcludes.changed.IsZero() {
		f.Changed = edgeExcludes.changed.Unix()
	}
	return f, err
}

// edgeExcludesSeqOf is the content number of the file when it has the whole of the list of this version
// (excludeStore.Version), else 0. It never waits: an older edge's Lua decides by the answer that this goes with, and a
// write to a slow disk may hold the lock.
func edgeExcludesSeqOf(version uint64) uint64 {
	x := &edgeExcludes
	if version == 0 || !x.mu.TryLock() {
		return 0
	}
	defer x.mu.Unlock()
	if version != x.version || len(x.left) > 0 || !bytes.Equal(x.made, x.rows) {
		return 0
	}
	return x.seq
}

// edgeExcludesText is a value or a host on a line.
func edgeExcludesText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("._~/-*?", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// edgeExcludesRows is the file but for its first line, and what is not in it.
func edgeExcludesRows(entries []excludeEntry) (out []byte, left []string) {
	// the operator's first, then the site owners' as they came: the last are what does not fit
	entries = slices.Clone(entries)
	slices.SortStableFunc(entries, func(a, b excludeEntry) int {
		if (a.By == "") != (b.By == "") {
			if a.By == "" {
				return -1
			}
			return 1
		}
		if a.By == "" {
			return 0
		}
		return a.CreatedAt.Compare(b.CreatedAt)
	})
	var b bytes.Buffer
	n := 0
	for _, e := range entries {
		row := edgeExcludesRow(e)
		if (e.Type != "host" && e.Type != "path") || wafExcludeProblem(e) != nil || n >= wafExcludeMax || b.Len()+len(row) > edgeExcludesMaxBytes {
			left = append(left, e.Type+" "+strconv.Quote(e.Value))
			continue
		}
		b.Write(row)
		n++
	}
	fmt.Fprintf(&b, "end %d\n", n)
	return b.Bytes(), left
}

// edgeExcludesRow is the lines of one.
func edgeExcludesRow(e excludeEntry) []byte {
	scope := scopeThatCounts(e)
	what, rules := "all", []int(nil)
	switch {
	case len(e.RuleIDs) > 0:
		what, rules = "rules", e.RuleIDs
	case e.KeepCritical:
		what = "critical"
	}
	row := fmt.Appendf(nil, "e %s %s %d %d %d %d %d %s\n", e.Type, what, max(e.ExpiresUnix, 0), len(rules), len(scope), len(e.CountryIn), len(e.ASNIn), edgeExcludesText(e.Value))
	for _, id := range rules {
		row = fmt.Appendf(row, "r %d\n", id)
	}
	for _, h := range scope {
		row = append(append(append(row, "s "...), edgeExcludesText(h)...), '\n')
	}
	for _, c := range e.CountryIn {
		row = fmt.Appendf(row, "c %s\n", c)
	}
	for _, a := range e.ASNIn {
		row = fmt.Appendf(row, "n %d\n", a)
	}
	return row
}

// runEdgeExcludes keeps the file current while this bridge serves.
func (b *NginxBridge) runEdgeExcludes(ctx context.Context) {
	if b.ListWAFExcludes == nil {
		return
	}
	path := defaultStatePath(edgeExcludesFile)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var rest time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Before(rest) || !edgeTablesWanted() {
			continue
		}
		if !b.writeEdgeExcludes(ctx, path, now) {
			rest = now.Add(10 * time.Second)
		}
	}
}

// writeEdgeExcludes writes the file if the list changed, it is gone or a minute old; false: it could not. The rows are
// made anew only for another list. It is also what tries to save a change again that could not be saved.
func (b *NginxBridge) writeEdgeExcludes(ctx context.Context, path string, now time.Time) bool {
	if last := edgeExcludesSaved.Load(); b.WAFExcludesSaveAgain != nil && (now.Unix()-last >= 10 || now.Unix() < last) {
		edgeExcludesSaved.Store(now.Unix())
		b.WAFExcludesSaveAgain()
	}
	x := &edgeExcludes
	return x.write(ctx, edgeExcludesKind(), path, now, func() []byte {
		if b.WAFExcludesUnread != nil && b.WAFExcludesUnread() {
			return nil // not known is not none
		}
		version := uint64(0)
		if b.WAFExcludesVersion != nil {
			version = b.WAFExcludesVersion()
		}
		if version != 0 && version == x.version && x.made != nil {
			return x.made
		}
		rows, left := edgeExcludesRows(b.ListWAFExcludes())
		if l := strings.Join(left, ", "); l != strings.Join(x.left, ", ") && l != "" {
			logging.Logf("[exclude] %d WAF excludes do not go to cfm-edge: %.500s", len(left), l)
		}
		x.version, x.made, x.left = version, rows, left
		return rows
	})
}
