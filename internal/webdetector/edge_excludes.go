package webdetector

// The WAF's excludes as cfm-edge reads them itself (cfm-edge NATIVE-WAF-EXCLUDES.md, which says the
// format; its reader is modules/cfm_waf/src/excludes.rs). The entries are excludeStore.List's.
//
// X1: the edge's Lua still decides, by the list it asks the bridge for (/nginx/waf/excludes), and
// compares. The file is renewed every minute; a list that the daemon cannot read is not written at all.

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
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

var (
	edgeExcludes     edgePolicyState
	edgeExcludesLeft string // the entries left out, as last logged
)

func edgeExcludesKind() edgePolicyKind {
	return edgePolicyKind{magic: edgeExcludesMagic, spare: edgeExcludesSpare, tag: "[exclude]", what: "the WAF excludes", renew: time.Minute}
}

// EdgeWAFExcludesFile: the content number of the file cfm-edge should have, and when it was written.
func EdgeWAFExcludesFile() (seq uint64, written int64, err error) {
	return edgeExcludesKind().newest(defaultStatePath(edgeExcludesFile))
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
		scope := scopeThatCounts(e)
		what, rules := "all", []int(nil)
		switch {
		case len(e.RuleIDs) > 0:
			what, rules = "rules", e.RuleIDs
		case e.KeepCritical:
			what = "critical"
		}
		var row bytes.Buffer
		fmt.Fprintf(&row, "e %s %s %d %d %d %d %d %s\n", e.Type, what, max(e.ExpiresUnix, 0), len(rules), len(scope), len(e.CountryIn), len(e.ASNIn), edgeExcludesText(e.Value))
		for _, id := range rules {
			fmt.Fprintf(&row, "r %d\n", id)
		}
		for _, h := range scope {
			fmt.Fprintf(&row, "s %s\n", edgeExcludesText(h))
		}
		for _, c := range e.CountryIn {
			fmt.Fprintf(&row, "c %s\n", c)
		}
		for _, a := range e.ASNIn {
			fmt.Fprintf(&row, "n %d\n", a)
		}
		if (e.Type != "host" && e.Type != "path") || wafExcludeProblem(e) != nil || n >= wafExcludeMax || b.Len()+row.Len() > edgeExcludesMaxBytes {
			left = append(left, e.Type+" "+strconv.Quote(e.Value))
			continue
		}
		b.Write(row.Bytes())
		n++
	}
	fmt.Fprintf(&b, "end %d\n", n)
	return b.Bytes(), left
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

// writeEdgeExcludes writes the file if the list changed, it is gone or a minute old; false: it could not.
func (b *NginxBridge) writeEdgeExcludes(ctx context.Context, path string, now time.Time) bool {
	return edgeExcludes.write(ctx, edgeExcludesKind(), path, now, func() []byte {
		if b.WAFExcludesUnread != nil && b.WAFExcludesUnread() {
			return nil // not known is not none
		}
		rows, left := edgeExcludesRows(b.ListWAFExcludes()) // (it sweeps out the expired ones)
		if l := strings.Join(left, ", "); l != edgeExcludesLeft {
			edgeExcludesLeft = l
			if l != "" {
				logging.Logf("[exclude] %d WAF excludes do not go to cfm-edge, and do not count there: %.500s", len(left), l)
			}
		}
		return rows
	})
}
