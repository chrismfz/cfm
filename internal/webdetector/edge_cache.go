package webdetector

// The Site Cache's policies as cfm-edge reads them itself (cfm-edge NATIVE-CACHE.md): one text
// file, written when a policy changes. The rows are
// siteCacheStore.PolicyFeed's.
//
// A write that fails (a full disk) goes to a second file in /run, as the edge tables do: a purge
// must reach the edge then too. "Written" goes up with every write, for the edge takes the newer of
// the two files and nothing renews them.

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"cfm/internal/logging"
)

// The file's name in the daemon's state directory, and in /run.
const (
	edgeCacheFile  = "site-cache.policy"
	edgeCacheMagic = "CFMCACHE1"
	// what cfm-edge refuses the whole file for
	edgeCacheHostMax = 255
	edgeCacheNameMax = 256
)

// edgeCacheSpare: "" in the tests, nowhere.
var edgeCacheSpare = "/run/cfm/" + edgeCacheFile

type edgeCacheState = edgePolicyState

var (
	edgeCache     edgeCacheState
	edgeCacheLeft string // the hosts left out, as last logged
)

func edgeCacheKind() edgePolicyKind {
	return edgePolicyKind{magic: edgeCacheMagic, spare: edgeCacheSpare, tag: "[site-cache]", what: "the policies"}
}

// edgeCacheRows is the file but for its first line, and what has no form in it. A line's
// letters: h a host, a its session cookies, t its tracking cookies, p its purged paths,
// o how long an old page may still be given, v its pages' own version, m its pages are on trial,
// r WooCommerce's "recently viewed" cookie is ignored. cfm-edge caches nothing for
// a host with a letter it does not know, so a new kind of limit needs only a new letter.
func edgeCacheRows(rows []CachePolicyRow) (out []byte, left []string) {
	var b bytes.Buffer
	n := 0
	seen := map[string]bool{}
	for _, r := range rows {
		h := r.Host
		if siteCacheEdgeNormalizeHost(h) != h || !siteCacheEdgeMatchable(h) || len(h) > edgeCacheHostMax || h == "*." || seen[h] || r.Generation < 0 {
			left = append(left, strconv.Quote(h)) // no request's host has this form
			continue
		}
		seen[h] = true
		static, page, strict := 0, "-", 0
		if r.Static != nil && r.Static.On {
			static = 1
		}
		if r.Micro != nil && r.Micro.On {
			ttl, _ := parseCacheTTL(r.Micro.TTL) // none given: 0, the edge's own
			if ttl < 0 {                         // more than a Duration holds
				ttl = math.MaxInt64
			}
			page = strconv.FormatInt(int64(ttl/time.Second), 10)
		} else if r.Trial {
			page = strconv.Itoa(siteCacheGainLife)
		}
		if r.StrictCookies {
			strict = 1
		}
		var names bytes.Buffer
		ok := true
		add := func(kind string, list []string) {
			for _, c := range list {
				ok = ok && c != "" && len(c) <= edgeCacheNameMax && !strings.ContainsAny(c, "\n\r")
				fmt.Fprintf(&names, "%s %s\n", kind, c)
			}
		}
		add("a", r.AuthCookies)
		add("t", r.TrackingCookies)
		if r.Micro != nil && r.Micro.On {
			if old, _ := parseCacheTTL(r.Micro.Stale); old > 0 {
				fmt.Fprintf(&names, "o %d\n", int64(old/time.Second))
			}
			if r.PageGeneration > 0 {
				fmt.Fprintf(&names, "v %d\n", r.PageGeneration)
			}
		} else if r.Trial { // (a cfm-edge that does not know the letter caches nothing for the host)
			names.WriteString("m 1\n")
		}
		if r.IgnoreViewed {
			names.WriteString("r 1\n")
		}
		for _, p := range r.Purged {
			fmt.Fprintf(&names, "p %d %s\n", p.Generation, p.Path)
		}
		if !ok { // a limit that cannot be said: the host caches nothing
			left = append(left, strconv.Quote(h))
			static, page = 0, "-"
			names.Reset()
		}
		fmt.Fprintf(&b, "h %s %d %d %s %d\n", h, r.Generation, static, page, strict)
		b.Write(names.Bytes())
		n++
	}
	fmt.Fprintf(&b, "end %d\n", n)
	return b.Bytes(), left
}

func edgeCacheEncode(seq uint64, written int64, rows []byte) []byte {
	return edgePolicyEncode(edgeCacheMagic, seq, written, rows)
}

func edgeCacheDecode(file []byte) (seq uint64, written int64, rows []byte, err error) {
	return edgePolicyDecode(edgeCacheMagic, file)
}

// EdgeCachePolicyFile: the content number of the file cfm-edge should have, and when
// it was written.
func EdgeCachePolicyFile() (seq uint64, written int64, err error) {
	return edgeCacheKind().newest(defaultStatePath(edgeCacheFile))
}

// runEdgeCache keeps the file current while this bridge serves.
func (b *NginxBridge) runEdgeCache(ctx context.Context) {
	if b.ListCachePolicy == nil {
		return
	}
	path := defaultStatePath(edgeCacheFile)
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
		if !b.writeEdgeCache(ctx, path, now) {
			rest = now.Add(10 * time.Second)
		}
	}
}

// writeEdgeCache writes the file if a policy changed or it is gone; false: it could not.
func (b *NginxBridge) writeEdgeCache(ctx context.Context, path string, now time.Time) bool {
	return edgeCache.write(ctx, edgeCacheKind(), path, now, func() []byte {
		policies := b.ListCachePolicy()
		if sw := publishedSiteCacheSwitches.Load(); sw != nil && !sw.SiteCache {
			// SITE_CACHE = 0: cfm-edge asks only this file about a static file. (Of a page the Lua asks, which has the switch.)
			for i := range policies {
				policies[i].Static = nil
			}
		}
		rows, left := edgeCacheRows(policies)
		if l := strings.Join(left, " "); l != edgeCacheLeft {
			edgeCacheLeft = l
			if l != "" {
				logging.Logf("[site-cache] cfm-edge caches nothing for %d hosts whose policy has no form in its file: %.500s", len(left), l)
			}
		}
		return rows
	})
}
